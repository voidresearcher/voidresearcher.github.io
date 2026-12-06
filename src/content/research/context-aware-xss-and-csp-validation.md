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

## Research Summary

Traditional automated XSS scanners generate high false-positive rates because they equate reflection in an HTTP response with exploitability. In practice, encoding, DOM sanitization, WAF transformations, and Content Security Policy (CSP) directives determine whether execution occurs.

---

## Methodology Studied in ReflexionX

1. **Four-Way Reflection Context Classification**:
   - **HTML Body** vs. **HTML Attribute** vs. **JavaScript String/Block** vs. **JSON/REST** endpoints (`xss_validator.py`), ensuring breakout payloads match the syntactic grammar of the sink.
2. **CSP-Aware Payload Selection**:
   - Parsing `Content-Security-Policy` headers before firing payloads so `script-src` restrictions steer testing toward valid event handlers, script gadgets, or DOM sinks instead of wasted `<script>` noise.
3. **Client-Side DOM, Fragment & Stored Flows**:
   - Static AST source-to-sink scanning (`dom_analyzer.py`), URL fragment `#` injection (`fragment_injector.py`), cross-page parameter tracking (`cross_page_tracker.py`), and automated `POST -> GET` stored XSS chains (`stored_xss_chain.py`).
4. **Headless Browser Verification**:
   - Confirming real JavaScript execution (`dialog` hooks and DOM mutations) inside Playwright Chromium (`xss_browser.py`) prior to CVSS 3.1 reporting.

---

## Linked Material

- [ReflexionX Project Architecture](/projects/reflexionx/)
- [Nimesh-Nakum/ReflexionX Repository ↗](https://github.com/Nimesh-Nakum/ReflexionX)
