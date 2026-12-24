---
title: "ReflexionX"
subtitle: "Autonomous Context-Aware XSS Discovery & Browser Validation Pipeline"
description: "10-phase XSS discovery framework combining URL harvesting, reflection context classification, CSP analysis, Dalfox/XSStrike/Nuclei orchestration, multi-provider AI reasoning, and Playwright execution verification."
pubDate: 2026-07-04
status: "active"
categories:
  - "Security Tools"
  - "Offensive Security"
  - "Research"
technologies:
  - "Python 3.8+"
  - "Bash"
  - "Playwright"
  - "Chromium"
  - "Dalfox"
  - "XSStrike"
  - "Katana"
  - "Nuclei"
tags:
  - "xss"
  - "web-security"
  - "playwright"
  - "browser-automation"
  - "csp-bypass"
  - "ai-agent"
github: "https://github.com/Nimesh-Nakum/ReflexionX"
ownership: "Original Repository (v1.0.0)"
featured: true
order: 2
verificationNote: "Audited against Nimesh-Nakum/ReflexionX: implements a 10-phase pipeline (not 8-phase) via reflexionx.sh and phases/*.sh, plus Python orchestrator.py, playwright browser validation (xss_browser.py), DOM AST analyzer (dom_analyzer.py), and 9-provider AI core (ai_core.py)."
---

## Overview

Most automated Cross-Site Scripting (XSS) scanners stop after observing that a parameter value is reflected in an HTTP response. Reflection alone is only a candidate signal—WAF rules, HTML entity encoding, or Content Security Policy (CSP) restrictions often prevent actual JavaScript execution.

**ReflexionX** bridges the gap between passive parameter discovery and verified browser execution. Built in Python and Bash (`v1.0.0`), it runs a **10-phase pipeline** that harvests URLs, classifies reflection contexts, inspects CSP headers, drives multiple specialized scanners, optionally invokes an LLM bypass agent, and confirms actual execution inside a headless Chromium browser via **Playwright**.

---

## Problem Statement

1. **False Positives in Reflection Scanners**: Reflected strings inside encoded attributes or strict CSP contexts waste triage time if not executed in a real DOM.
2. **Context-Blind Payload Spraying**: Throwing generic `<script>` tags fails inside JavaScript string literals, HTML attributes, JSON responses, or `script-src 'self'` policies.
3. **Disconnected Workflows**: Researchers often glue together `gau`, `katana`, `httpx`, `dalfox`, `XSStrike`, and manual Playwright scripts by hand without unified state or checkpointing.

---

## Verified 10-Phase Pipeline

Verified directly in `reflexionx.sh` and `phases/`:

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                        ReflexionX v1.0.0 Architecture                       │
├─────────────────────────────────────────────────────────────────────────────┤
│  Phase 1  · URL Collection     (phase_collect.sh: gau + waybackurls + katana)│
│  Phase 2  · Pre-Filtering      (phase_filter.sh: context_manager.py dedup)   │
│  Phase 3  · Live Probing       (phase_filter.sh: httpx probe + WAF fallback) │
│  Phase 4  · Reflection Check   (phase_validate.sh: curl canary + validator)  │
│  Phase 5  · DOM & Chain Prep   (phase_analysis.sh: dom_analyzer, fragment,   │
│                                 cross_page_tracker, stored_xss_chain)        │
│  Phase 6  · Prioritization     (phase_prioritize.sh: score_url -> targets)   │
│  Phase 7  · Multi-Scanner      (phase_scan.sh: dalfox + XSStrike + nuclei +  │
│                                 param_miner)                                 │
│  Phase 8  · AI Agentic Loop    (phase_ai.sh: reflexion_agent.py via ai_core) │
│  Phase 9  · Browser Validation (phase_browser.sh: Playwright + OOB + triage) │
│  Phase 10 · Reporting          (phase_report.sh: report.py + AI CVSS 3.1)    │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Core Implemented Modules

### 1. Context Classification & CSP Parsing (`xss_validator.py`, `context_loader.py`)
- Classifies reflection locations into **HTML Body**, **HTML Attribute**, **JavaScript Block**, and **JSON / REST** contexts.
- Inspects `Content-Security-Policy` headers so payload strategies adapt when inline `<script>` execution is blocked.

### 2. DOM, Fragment, Stored & Cross-Page Tracking (`phases/phase_analysis.sh`)
- **`dom_analyzer.py`**: JavaScript source-to-sink analysis (paired with `js_semantic_oracle.py`).
- **`fragment_injector.py`**: Targets client-side URL fragment (`#`) DOM XSS sinks.
- **`cross_page_tracker.py`**: Tracks parameters submitted on one endpoint that reflect or render on another page.
- **`form_extractor.py` & `stored_xss_chain.py`**: Auto-discovers POST forms (`-A`) and executes `POST -> GET -> verify` stored XSS chains.

### 3. Multi-Scanner & Hidden Parameter Mining (`phases/phase_scan.sh`)
- Integrates **`dalfox`**, **`XSStrike`**, **`nuclei`**, and Arjun-style **`param_miner.py`**, coordinated with `waf_evasion_engine.py` and `rate_control.py`.
- Ships 11 specialized payload lists in `payloads/` (`advanced_waf_bypass.txt`, `blind_xss.txt`, `csp_bypass.txt`, `dom_xss.txt`, `mxss.txt`, `polyglots.txt`, `rare_handlers.txt`, and context breakouts).

### 4. Playwright Browser Validation & Triage (`xss_browser.py`, `poc_triage.py`)
- Launches headless Chromium via Playwright (`-V` flag) to monitor native browser `dialog` events (`alert`/`confirm`/`prompt`) and DOM mutations, eliminating unexecutable reflection false positives.
- Supports Blind/OOB XSS callbacks (`oob_handler.py`) and state resume (`checkpoint.py` via `-R`).

### 5. Unified Multi-Provider AI Core (`ai_core.py`, `reflexion_agent.py`)
- Abstracts OpenRouter, OpenAI, Anthropic, Gemini, Ollama, LM Studio, vLLM, Together, and Groq behind one interface.
- Drives phase-aware payload synthesis (`ai_payload_generator.py`), false-positive triage (`ai_fp_triage.py`), exploit chain synthesis (`chain_synthesizer.py`), and HTML/JSON reporting (`ai_report_generator.py`).

---

## CLI Usage & Module Self-Tests

```bash
# Basic domain scan
./reflexionx.sh -d target.com

# Browser validation + DOM analysis + fragment injection + AI agent
./reflexionx.sh -d target.com -V -D -F --ai

# Auto-extract POST forms for stored XSS + stealth jitter through proxy
./reflexionx.sh -d target.com -V -A -S -p http://127.0.0.1:8080

# Python module self-tests
python3 xss_validator.py --test
python3 xss_browser.py --test
python3 dom_analyzer.py --test
```

---

## Dependencies & Runtime Requirements

- **Core Runtime**: Python 3.8+, Bash, `curl`, and Chromium binaries installed via `playwright install chromium`.
- **External Recon / Scan Binaries**: `gau`, `waybackurls`, `katana`, `httpx`, `dalfox`, `XSStrike`, `nuclei`.
- **Optional AI Layer**: API key or local endpoint for any supported provider configured through `ai_core.py` (OpenRouter, OpenAI, Anthropic, Gemini, Ollama, LM Studio, vLLM, Together, or Groq).

---

## Verified Limitations & Future Development

- **Limitations**:
  - Multi-scanner orchestration depends on external CLI binaries remaining compatible with expected output formats.
  - Headless Playwright verification increases scan latency compared to raw HTTP fuzzing, and authenticated stored XSS chains require explicit session cookies and target-safe cleanup.
  - Heavily obfuscated client-side SPA bundles can limit static AST source-to-sink precision (`dom_analyzer.py`), requiring runtime browser validation as the final arbiter.
- **Future Work (Roadmap)**:
  - `v1.1.0`: Expanded phase dispatch and richer tool-use integration inside `reflexion_agent.py`.
  - `v2.0.0`: Distributed worker scanning and centralized findings aggregation.

---

## References

- **W3C Content Security Policy Level 3** — `script-src` nonces, hashes, and `'strict-dynamic'`
- **OWASP Cross-Site Scripting Prevention Cheat Sheet** — Context-aware output encoding
- **Playwright Documentation** — Headless Chromium automation and `dialog` event interception
- **FIRST CVSS v3.1 Specification** — Severity scoring methodology

---

## Related Research

- [Context-Aware XSS Classification, CSP Parsing & Headless Execution Triage](/research/context-aware-xss-and-csp-validation/)

---

## Development Status & Scope

- **Status**: **Active (`v1.0.0`)** — modular Python & Bash architecture with self-test hooks across core modules.
- **Authorization**: Designed strictly for authorized penetration testing, bug bounty programs, and vulnerable practice labs (DVWA, Google XSS Game, PortSwigger Web Security Academy).
