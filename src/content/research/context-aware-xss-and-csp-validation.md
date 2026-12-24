---
title: "Context-Aware XSS Classification, CSP Parsing & Headless Execution Triage"
description: "Research behind ReflexionX: separating raw HTTP parameter reflections from browser-confirmed JavaScript execution across HTML, attribute, JS, JSON, and DOM contexts."
pubDate: 2026-07-04
category: "Vulnerability Research"
status: "lab-verified"
tags: ["xss", "csp", "dom-xss", "playwright", "web-security"]
relatedRepo: "https://github.com/Nimesh-Nakum/ReflexionX"
relatedArticle: "/projects/reflexionx/"
order: 5
---

## Research Summary & Problem Statement

Traditional automated XSS scanners suffer from high false-positive rates because they equate **HTTP response reflection** with **JavaScript execution**. In modern web applications, context-dependent output encoding, client-side sanitization (e.g., DOMPurify), WAF normalization, `Content-Type` headers, and **Content Security Policy (CSP)** directives determine whether a reflected byte sequence ever parses as executable code.

This research brief documents the four-stage verification methodology engineered into **ReflexionX** to move from noisy string matching to browser-confirmed execution triage.

---

## Methodology Studied in ReflexionX

### 1. Four-Way Reflection Context Classification (`xss_validator.py`)
Before selecting exploit payloads, canary probes are parsed against the response structure to classify the exact syntactic grammar surrounding the reflection:
- **HTML Body**: Requires tag-opening breakouts (`<script>`, `<img onerror=...>`).
- **HTML Attribute**: Depends on quote delimiter (`"`, `'`, or unquoted) and whether the attribute is an event handler or URI sink (`href="javascript:..."`).
- **JavaScript String / Block**: Requires closing the active string/statement context (`';...//`) rather than injecting HTML tags.
- **JSON / REST Endpoints**: Evaluated for `Content-Type` safety (`application/json` vs misconfigured `text/html`) and client-side rendering sinks.

### 2. CSP-Aware Payload Selection
`Content-Security-Policy` headers are parsed prior to active payload generation. When `script-src` disallows `'unsafe-inline'` or restricts origins via nonces/hashes, naive `<script>` payloads generate pure noise. Policy analysis steers testing toward permitted CSP bypass primitives, allowed script gadgets, or non-inline DOM sinks where applicable.

### 3. Client-Side DOM, Fragment & Stored Flows
Server-side HTTP responses alone miss client-side execution paths. ReflexionX separates these into dedicated analyzers:
- **Static AST source-to-sink mapping** (`dom_analyzer.py`) to locate flows from `location.search` / `location.hash` / `postMessage` into `innerHTML`, `eval`, or `document.write`.
- **URL fragment (`#`) injection** (`fragment_injector.py`), which never hits server logs but executes inside client routers.
- **Cross-page parameter tracking** (`cross_page_tracker.py`) and automated `POST → GET` **stored XSS chains** (`stored_xss_chain.py`).

### 4. Headless Browser Verification (`xss_browser.py`)
A finding is only promoted past "candidate reflection" once **Playwright Chromium** observes real execution (intercepted `dialog` hooks or expected DOM mutations) under the target's actual headers, MIME type, and CSP. Confirmed findings are scored with **CVSS 3.1** context.

---

## Security Implications, Defense & Limitations

- **Primary Mitigations**: Apply strict **context-aware output encoding** at render time (HTML, attribute, JS string, URL), sanitize rich HTML with maintained allow-list libraries (e.g., **DOMPurify**), deploy nonce-based **Content Security Policy** (`script-src 'nonce-...' 'strict-dynamic'; object-src 'none'; base-uri 'none'`), and enforce **Trusted Types** to block raw string assignments into DOM sinks (`innerHTML`, `eval`).
- **Dynamic JS frameworks**: Heavily obfuscated SPA bundles can hide runtime data flows from static AST matching; headless execution remains essential for final validation.
- **Auth & session scope**: Stored XSS verification requires dedicated authenticated test accounts and cleanup discipline to avoid leaving persistent probes in shared staging environments.

---

## References

- **W3C Content Security Policy Level 3** — `script-src`, nonces, and strict-dynamic semantics
- **OWASP Cross-Site Scripting Prevention Cheat Sheet** — Context-aware output encoding rules
- **MITRE ATT&CK T1189 / CWE-79** — *Improper Neutralization of Input During Web Page Generation*

---

## Linked Material

- [ReflexionX Project Architecture](/projects/reflexionx/)
- [Nimesh-Nakum/ReflexionX Repository ↗](https://github.com/Nimesh-Nakum/ReflexionX)
