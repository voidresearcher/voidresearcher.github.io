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

## Research Summary

Security automation tools fail in real assessments when they ignore target defenses, host capacity, scope boundaries, and auditability. Building and hardening **SWATH** surfaced several practical security-engineering patterns.

---

## Engineering Patterns Verified in Code

1. **Conditional Execution via Confidence-Tiered Tags**:
   - `TagManager` decouples phases from rigid scripts: `httpx` emits `has_live_web` and confidence-scored `has_waf`; `whatweb`/`wappalyzer` emit `has_wordpress` or `has_api`, gating downstream `wpscan` or `arjun` via YAML `if_tag` conditions.
2. **Safety Guardrails (`ScopeEnforcer`, `BudgetTracker`, Phase 7 Gate)**:
   - Wildcard scope validation blocks out-of-scope domains before execution; request/time budgets prevent runaway scans; Phase 7 pauses for operator `y/N` confirmation before active vulnerability probes run.
3. **Resource-Aware Execution & Checkpointing**:
   - `AdaptiveScheduler` and `SmartTimeoutV2` inspect output growth and CPU/IO deltas (`psutil`) inside a memory-capped Kali Docker container, while `checkpoint.json` enables clean scan resumption.
4. **Blue-Team Telemetry Bridge (`core/siem_formatter.py`)**:
   - Normalizes scanner execution events with `data/tool_fingerprints.json` (`detection_risk` / `defender_visibility`) into Splunk JSON, Micro Focus ArcSight CEF, and IBM QRadar LEEF.

---

## Linked Material

- [SWATH Project Architecture & Audit](/projects/swath/)
- [SWATH GitHub Repository ↗](https://github.com/SWATH-Project/SWATH---AI-Powered-Bug-Hunter)
