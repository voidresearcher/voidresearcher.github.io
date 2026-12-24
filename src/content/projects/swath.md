---
title: "SWATH"
subtitle: "Containerized Tag-Driven Reconnaissance & Vulnerability Orchestrator"
description: "Collaborative 7-phase security automation orchestrator integrating 19 curated tool modules inside a Kali Docker container with resumable checkpoints, adaptive WAF evasion, and SIEM export (JSON, CEF, LEEF)."
pubDate: 2026-08-30
status: "active"
categories:
  - "Security Tools"
  - "Offensive Security"
  - "Infrastructure"
technologies:
  - "Python"
  - "Docker"
  - "Kali Linux"
  - "SQLite"
  - "Flask"
  - "OpenRouter AI"
  - "YAML"
  - "SIEM (JSON/CEF/LEEF)"
tags:
  - "red-team"
  - "reconnaissance"
  - "security-automation"
  - "docker"
  - "waf-evasion"
  - "siem"
github: "https://github.com/SWATH-Project/SWATH---AI-Powered-Bug-Hunter"
ownership: "Collaborative Project"
featured: true
order: 1
verificationNote: "Audited against source code: 7 phases and 19 implemented modules under modules/ are verified (the repo README headline mentions 31 tools in one section while its methodology/Dockerfile/orchestrator reference and implement 19 modules). Docker isolation, checkpoint/resume, and Splunk/ArcSight/QRadar SIEM formatters are verified in code."
---

## Overview

**SWATH (Surgical Web Asset Tracking & Hunting)** is a containerized web reconnaissance and vulnerability discovery orchestrator built to replace noisy, uncoordinated shell-script chains with tag-driven conditional execution.

Instead of blindly running every scanner sequentially, SWATH drives a **7-phase YAML-defined pipeline** via `OrchestratorV2` (`core/orchestrator_v2.py`), emits intelligence tags through `TagManager`, adapts downstream tool flags when WAF signatures appear, enforces target scope and request budgets, and gates aggressive vulnerability scanning behind an explicit human confirmation prompt (`y/N`).

---

## Problem Statement

Typical automated reconnaissance wrappers suffer from three recurring operational failures:

1. **Signal-to-Noise Collapse**: Running unrelated tools (e.g., `wpscan` on non-WordPress targets or `dalfox` with zero discovered parameters) wastes bandwidth and clutters logs.
2. **Unthrottled WAF Bans & Resource Exhaustion**: Parallel Go/Python binaries quickly trigger rate limits (`HTTP 429`) or exhaust host RAM when launched without capacity awareness.
3. **Fragile State & Non-Standard Telemetry**: Interrupted scans lose progress, and raw CLI text outputs cannot be ingested cleanly by SOC/SIEM pipelines.

---

## Verified Architecture

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                    SWATH CLI / Interactive Console (swath.py)               │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  OrchestratorV2 (core/orchestrator_v2.py)                                   │
│   ├─ ScopeEnforcer (wildcard in/out-of-scope rules in ~/.swath/scope.json)  │
│   ├─ TagManager (confidence-tiered gating via YAML `if_tag` conditions)     │
│   ├─ BudgetTracker (request & time ceilings -> BudgetExceededError)         │
│   ├─ AdaptiveScheduler + SmartTimeoutV2 (CPU/RAM/IO activity scaling)       │
│   ├─ Checkpoint / Resume (checkpoint.json + SQLite ~/.swath/history.db)     │
│   └─ SIEMFormatter (Splunk JSON · ArcSight CEF · IBM QRadar LEEF)           │
│                                                                             │
│  Execution Environment: Dockerfile.kali (kalilinux/kali-rolling, uid=1000)  │
│  Optional AI Layer: ai/methodology_engine.py + ai/report_generator.py       │
│  Web Dashboard: dashboard/app.py (Flask UI on port 5000)                    │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 7-Phase Workflow & Verified Tool Modules

Inspecting `modules/` and `core/orchestrator_v2.py` confirms **19 implemented Python tool modules** (plus `nuclei_auth` alias) organized across **7 execution phases**:

| Phase | Stage | Implemented Modules (`modules/`) | Key Emitted Tags | Human Gate |
|---|---|---|---|---|
| **1** | Passive Recon | `subfinder`, `crtsh` | `has_subdomains` | No |
| **2** | Secrets & OSINT | `gitleaks`, `trufflehog` | `leaked_credentials` | No |
| **3** | Live Asset Discovery | `httpx`, `naabu` | `has_live_web`, `has_waf`, `has_cdn`, `has_open_ports` | No |
| **4** | Surface Intelligence | `whatweb`, `wappalyzer` | `has_tech_intel`, `has_wordpress`, `has_api`, `has_graphql` | No |
| **5** | Enumeration | `katana`, `gau`, `paramspider`, `arjun`, `graphql_voyager` | `params_found`, `hidden_params_found` | No |
| **6** | Content Discovery | `ffuf`, `wpscan` | `admin_panel_found`, `backup_files_found` | No |
| **7** | Vulnerability Scanning | `nuclei`, `subjack`, `dalfox`, `sqlmap` | `has_vulnerabilities`, `xss_found`, `sqli_found` | **Yes (`y/N`)** |

> **Audit Clarification on Tool Count:** While one section of the repository README cites "31 curated tools" and includes JS/API/Cloud rows in a visual matrix, the actual `modules/` tree, `Dockerfile.kali`, and `professional.yaml` implement **19 tool modules** across the 7 phases.

---

## Verified Capabilities

### 1. Resumable Workflows & Persistent History
- After each tool completes, SWATH records completed tools, active tags, and current phase into `output/<domain>/checkpoint.json`.
- Running `python3 swath.py resume <domain>` reloads tags into `TagManager` and skips already-completed modules.
- `core/database.py` and `core/scan_history.py` persist targets, assets, and findings in SQLite (`~/.swath/history.db`), supporting historical snapshot comparison via `core/diff_engine.py`.

### 2. Dockerized Kali Isolation
- `Dockerfile.kali` builds on `kalilinux/kali-rolling:latest`, installs Go and Kali security binaries, configures Node.js/Wappalyzer and a Python venv, and runs under non-root user `swath` (`uid=1000`).
- `docker-compose.yml` isolates execution on a dedicated bridge network (`swath`), mounts `./:/swath` and `~/.swath:/root/.swath`, exposes the Flask dashboard on port `5000`, and sets a `3G` container memory limit (with `4GB` noted in docs).

### 3. SIEM Export Capabilities (`core/siem_formatter.py`)
`SIEMFormatter` normalizes scan events alongside `data/tool_fingerprints.json` (`detection_risk` and `defender_visibility` metadata) into three verified output formats:

| Format | Target Platform | Implementation |
|---|---|---|
| `json` | Splunk / Elastic / Generic SIEM | Structured JSON event serializer |
| `cef` | Micro Focus ArcSight | `CEF:0\|SWATH\|BugBountyFramework\|3.0\|...` |
| `leef` | IBM QRadar | `LEEF:1.0\|SWATH\|BugBountyFramework\|3.0\|...` |

### 4. Interactive Console, Monitoring & AI Assistance
- **Interactive Console (`core/console.py`)**: Metasploit-style `cmd.Cmd` REPL (`use <domain>`, `targets`, `scan quick|full`).
- **Autonomous WAF Adaptation**: High-confidence `has_waf` detection from `httpx` triggers per-tool throttling flags and User-Agent rotation in `BaseModule`.
- **OpenRouter AI Helpers**: `ai/methodology_engine.py` generates constrained YAML methodologies validated against the tool registry; `ai/report_generator.py` synthesizes Markdown findings reports.

---

## Dependencies & Runtime Environment

- **Container Runtime**: Docker & Docker Compose executing `Dockerfile.kali` (`kalilinux/kali-rolling:latest`, non-root user `swath`, `uid=1000`).
- **Core Stack**: Python venv, Go security binaries, Node.js/Wappalyzer, SQLite (`~/.swath/history.db`), Flask dashboard (`dashboard/app.py`), and `psutil` for resource monitoring.
- **Optional AI Layer**: OpenRouter API credentials when enabling `ai/methodology_engine.py` or `ai/report_generator.py`.

---

## Verified Limitations & Future Development

- **Limitations**:
  - The current `modules/` tree implements **19 modules** across 7 phases (even though one section of the repository README cites "31 curated tools").
  - Module parsers rely on upstream CLI tool output schemas; pinning tool versions inside `Dockerfile.kali` is required to prevent breaking changes.
  - WAF adaptation currently focuses on concurrency throttling and User-Agent rotation rather than semantic payload mutation.
- **Future Development**:
  - Harmonize README tool matrix counts with implemented `modules/` entries.
  - Expand automated unit/integration tests covering `SIEMFormatter` and `checkpoint.json` recovery paths.

---

## References

- **ArcSight Common Event Format (CEF)** & **IBM QRadar LEEF** normalization specifications
- **Docker Engine Documentation** — Non-root container isolation and memory limits
- **MITRE ATT&CK TA0043** — *Reconnaissance*

---

## Related Research

- [Tag-Driven Recon Orchestration, WAF Adaptation & SIEM Normalization](/research/tag-driven-recon-and-siem-telemetry/)

---

## My Contributions & Development Status

- **Role**: Collaborative contributor alongside `prince-dholakiya`.
- **Verified Commits**: Production hardening fixes, SWATH rebranding updates, pre-flight checks (`v1.0.1`, commit `3176d17`), and repository documentation updates (`05440cf`).
- **Status**: **Active** (`v1.0.1`), intended strictly for authorized reconnaissance and bug bounty testing.
