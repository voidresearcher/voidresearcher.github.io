---
title: "Engagement Management, Reporting & Purple Teaming"
description: "Complete operational workflow for authorized offensive engagements: scoping and RoE, adversary emulation planning, deconfliction, evidence handling, purple teaming, detection validation, metrics, reporting, cleanup, retesting, and reusable templates."
chapter: 15
phase: "Operations & Purple Team"
difficulty: "intermediate"
order: 15
tags: ["red-team", "purple-team", "reporting", "scoping", "rules-of-engagement", "detection-engineering", "mitre-attack", "governance"]
---

## Operational Objective

Technical exploitation is only useful if it is **safe, lawful, measurable, and actionable** for the organization. Engagement management turns isolated findings into a repeatable program: clear scope and rules of engagement (RoE) → realistic threat-informed objectives → controlled execution and evidence capture → detection/response analysis → prioritized remediation → validation/retest.

A professional red-team report answers three questions:

1. **What could a real adversary achieve against this organization, and how?**
2. **Which controls and people detected, slowed, or stopped it—and which failed?**
3. **What should be fixed first, and how will we verify the fix?**

---

## 1. Engagement Types & Program Maturity

| Engagement | Primary Goal | Stealth/Adversary Simulation | Typical Output |
|---|---|---|---|
| **Vulnerability Assessment** | Identify and classify weaknesses | Not adversary-simulated | Inventory, findings, severity/remediation |
| **Penetration Test** | Validate exploitability and impact of weaknesses within scope | Limited (may avoid noisy tests) | Technical + executive report, evidence, remediation |
| **Red Team** | Emulate a realistic adversary against people, processes, and technology to test detection/response | Yes; objective-based, often covert, multi-stage | Attack narrative, objectives, detection/response gaps, prioritized fixes |
| **Purple Team** | Collaborative adversary emulation to validate and improve detections | Open/controlled, iterative | Test cards, detection coverage, tuned rules, SOC feedback |
| **Adversary Emulation** | Replicate specific threat actor TTPs mapped to ATT&CK | Depends on plan | ATT&CK coverage, telemetry/detection gaps |
| **Threat Hunt / Detection Assessment** | Proactively search telemetry for undetected activity | No exploitation beyond scope | Hunt hypotheses, queries, findings, detections |
| **Tabletop Exercise** | Test decision-making/communications during a scenario | Discussion-based | After-action report, process improvements |
| **Cloud/Application/Specialized Assessment** | Focused technical validation for cloud, web, API, mobile, OT, wireless, etc. | Depends | Specialized findings and remediation |
| **Bug Bounty / Crowdsourced** | Continuous external vulnerability discovery under platform rules | Individual researchers | Validated bug reports, program learnings |

**Maturity progression:** ad hoc testing → repeatable pentest program → threat-informed red team → continuous purple team/detection engineering → objective/control validation linked to business risk. Metrics should mature from “number of bugs” to **coverage of priority threats, time-to-detect/respond, control effectiveness, and remediation/retest rates**.

---

## 2. Scoping, Rules of Engagement & Legal Foundations

### Scope Definition

Write explicit **in-scope / out-of-scope** lists:

- **External assets:** exact domains, subdomains, IP ranges/CIDR, cloud accounts/tenants/subscriptions/projects, mobile apps, APIs, third-party/SaaS.
- **Internal assets:** AD domains/forests, network ranges, hostname patterns, cloud tenants, Kubernetes clusters, OT/IoT segments, production vs test environments.
- **People/process:** whether phishing, vishing, physical, social engineering, and helpdesk testing are allowed; target populations and excluded individuals (e.g., executives unless approved, legal/HR if excluded).
- **Data:** permitted data types, prohibited PII/PHI/financial data, exfiltration limits, encryption/storage rules, retention/deletion.
- **Time windows:** start/end dates, allowed hours for noisy/high-impact tests, blackout periods (financial close, mergers, holidays, production freezes).
- **Techniques:** allowed/forbidden (destructive exploits, DoS, password spraying thresholds, evasion, persistence, credential dumping, lateral movement, cloud key creation).
- **Emergency stop:** conditions and contacts; agreement on when the engagement pauses immediately.

### RoE & Contracts

- **Authorization letter / statement of work / master services agreement** signed by an officer of the client with authority; include testing authorization, scope, dates, and emergency contacts.
- **Insurance/indemnification**, confidentiality/NDA, data processing agreement, background checks, subcontractor authorization, and export/legal review as needed.
- **Deconfliction:** share source IPs, domains, certificates, user-agents, tool signatures, and planned activity with client SOC/blue team/helpdesk (or a named trusted contact) under need-to-know. For red team stealth, agree on a **trusted agent** and escalation path to avoid false alarms or law-enforcement issues.
- **Evidence ownership:** client owns engagement data; agree on storage, encryption, access, retention, and destruction.
- **Stop criteria:** out-of-scope discovery, accidental data access, service degradation, real compromise by a third party, legal/ethical issue, or any request from the authorized client contact.

### Scoping Checklist

- [ ] Signed authorization/SoW and emergency contacts
- [ ] In-scope asset list with owners and exclusions (IPs, domains, cloud IDs, hostnames, people)
- [ ] Rules for phishing/social/physical/cloud/persistence/data handling
- [ ] Allowed tools/traffic patterns and deconfliction details
- [ ] Time windows, blackout periods, safe-testing constraints
- [ ] Data classification/encryption/retention and cleanup plan
- [ ] Communication cadence, status reporting, critical-finding escalation path
- [ ] Insurance/legal/NDA/privacy review complete
- [ ] Rollback/snapshot plan for high-impact tests and lab availability

---

## 3. Threat-Informed Planning & Adversary Emulation

### Business Objectives First

Work with stakeholders to define **crown jewels** (e.g., identity provider, payment data, source code, customer database, OT/SCADA, executive access) and **priority adversary scenarios** (ransomware, BEC, insider threat, supply chain, cloud identity takeover, APT espionage). Objectives should be measurable:

- “Obtain access to the test finance database as a finance admin” (not “get Domain Admin” arbitrarily).
- “Determine whether SOC detects and contains a realistic AiTM phishing → cloud token theft chain within 30 minutes.”
- “Validate whether Tier-0 AD compromise can reach Entra ID tenant admin and whether session revocation works.”

### Threat Intelligence & ATT&CK Mapping

Use internal CTI, industry reports, and MITRE ATT&CK to prioritize TTPs relevant to the client’s sector and architecture. Build an **Adversary Emulation Plan** with:

- Threat actor(s)/scenario, motivation, initial access, target assets, business impact.
- Mapping of TTPs to ATT&CK techniques/sub-techniques and required telemetry.
- Planned actions, tools, safety constraints, deconfliction, objectives.
- Detection hypotheses and success criteria for both red and blue teams.

A simple planning table:

| Objective | ATT&CK TTPs | Entry Vector | Target | Safety Constraint | Detection Hypothesis |
|---|---|---|---|---|---|
| Cloud admin proof | T1078.004, T1528, T1552.004 | Authorized test user + simulated token theft | Test tenant finance group | Read-only proof, no real mail access | Entra ID sign-in risk + token replay alert |
| AD Tier-0 escalation | T1003.006, T1558.003 | Lab-like ADCS misconfiguration | Lab domain | No krbtgt modification; limited DCSync test account | 4662/5136 alerts |
| Host attack path | T1566, T1059.001, T1055 | Approved lab workstation | Test endpoint | Isolated VLAN; no production persistence | EDR script block + process injection telemetry |

**Tools:** MITRE ATT&CK Navigator layers (JSON), `MITRE Engenuity` adversary emulation plans/CTID, `Atomic Red Team`, `Caldera`, purple-team test-card repositories, internal threat intel platforms. Use versioned planning files in a client-specific repository with access control.

---

## 4. Execution, Communication & Evidence Discipline

### Kickoff & Communication Cadence

- **Kickoff:** confirm scope, contacts, deconfliction, emergency stop, reporting cadence, tooling/communications channels; verify all participants have authorization.
- **Daily/scheduled updates:** status, activities completed, blockers, critical findings, upcoming high-impact actions; avoid sensitive details in unencrypted channels.
- **Critical finding escalation:** immediately notify the designated contact if you gain domain/tenant admin, access real sensitive data, cause instability, or discover active compromise by a real adversary. Preserve evidence, stop the high-impact action, and follow the agreed containment/deconfliction process.
- **Change control:** any scope/technique change requires written approval from the authorized signatory (email/ticket). Never expand scope opportunistically.

### Evidence Quality

Capture evidence that is **reproducible, timestamped, attributable, and minimally sensitive**:

- Exact command, tool version, target hostname/IP, account/session, timestamp/timezone, output/hash/HTTP request-response, and screenshots where appropriate.
- Keep raw logs/artifacts encrypted and backed up; use hashing (`sha256sum`) for files collected; maintain a chain-of-custody if legal/forensic use is possible.
- Redact or avoid unnecessary secrets/PII in reports; reference where full evidence is stored rather than pasting credentials.
- Separate **observed facts** from **inferences/untested hypotheses**; never claim an exploit worked if you did not validate it. A scanner finding is not proof of exploitability.

```bash
# Example evidence/log hygiene
mkdir -p ~/engagements/<client>/evidence/{logs,artifacts,findings}
sha256sum artifact.bin >> evidence/artifacts/SHA256SUMS
# Timestamped operator log via shell history/script or terminal logging; do not log plaintext secrets
# Use a dedicated engagement git repo for plans/test cards/rules only (no client data unless approved)
```

### Safe Exploitation

- Validate findings with the least invasive proof: read a benign marker, request a harmless callback, demonstrate a permission check. Avoid dumping entire databases or modifying/deleting production data.
- Check for fragile system state (clustering, replication, licensing, rate limits) before testing; snapshot/rollback where possible.
- If an exploit crashes a service or causes unexpected impact, stop, notify the emergency contact, and assist with recovery. Do not attempt to “hide” impact.
- Treat credentials, tokens, certificates, and sessions as highly sensitive; store only what is needed for proof/cleanup and revoke/delete afterward.

---

## 5. Purple Teaming & Detection Validation

### Purple Team Model

Purple teaming is a **collaborative feedback loop** between offensive operators and defenders/SOC engineers. It is usually **not covert**: both teams agree on the TTPs, timing, safety limits, and success criteria in advance, then execute/observe/tune/retest.

```text
Threat intel / ATT&CK selection
   -> Test plan & safety rules
   -> Execute emulation (Atomic Red Team / Caldera / manual / red team replay)
   -> Collect telemetry (EDR, SIEM, cloud, identity, network)
   -> Compare observed vs expected (detection coverage matrix)
   -> Tune/create detections, response playbooks, preventive controls
   -> Retest end-to-end and document residual gaps
```

### Test Cards

A test card links an ATT&CK behavior to telemetry, expected detection, and validation steps:

| Field | Example |
|---|---|
| Test ID / Technique | PT-001 / T1059.001 PowerShell |
| Objective | Detect suspicious encoded PowerShell spawning network connection from Office |
| Preconditions | Lab/approved endpoint, Sysmon + PowerShell 4104 + EDR sensor healthy |
| Execution | `powershell.exe -NoP -W Hidden -EncodedCommand <benign test string>` |
| Expected telemetry | Sysmon 1 process create, 3 network, PowerShell 4104 script block |
| Expected detection | SOC rule `Encoded PowerShell from Office child process` triggers high severity |
| Actual result | Alert fired in 25s; EDR blocked at execution (note blocked vs detected) |
| Gaps / tuning | False positive from IT admin tool; tune parent/args; add automated response |
| Cleanup | No persistent artifacts; remove test script/log; snapshot restored |

### Tools & Workflow

```powershell
# Atomic Red Team execution in an isolated authorized lab
Import-Module Invoke-AtomicRedTeam
Invoke-AtomicTest T1059.001 -ShowDetailsBrief
Invoke-AtomicTest T1059.001 -TestNumbers 1
# After validation, always clean up artifacts
Invoke-AtomicTest T1059.001 -TestNumbers 1 -Cleanup
```

```bash
# Detection-as-code workflow (store rules in git; export converted queries to SIEM)
sigma check rules/t1059_encoded_powershell.yml
sigma convert -t splunk rules/t1059_encoded_powershell.yml > build/splunk_query.txt
# Validate EVTX/log evidence with Chainsaw or Hayabusa in a lab
chainsaw hunt evidence/evtx/ -s rules/ --output evidence/chainsaw.csv
```

**Caldera:** deploy in a lab per official docs; use abilities aligned to the test plan; collect endpoint telemetry; map results to ATT&CK. **MITRE Engenuity / Center for Threat-Informed Defense** adversary emulation plans and **Atomic Red Team** provide reusable test content; adapt safely rather than running everything blindly. **Detection content:** Sigma rules, EDR queries, SIEM correlation, cloud audit queries, and response playbooks. Use **detection-as-code** versioning, peer review, unit tests/fixtures, deploy pipeline, and regular regression testing.

### Metrics for Purple Teams

- **Coverage:** percentage of priority ATT&CK techniques tested with at least one validated detection/prevention.
- **Detection rate / prevention rate:** tests that produced expected telemetry and alert/block.
- **MTTD / MTTR:** time from execution to alert and to containment/response in tabletop/emulation.
- **False positive rate / analyst workload:** alerts per test vs benign baseline; tuning improvements.
- **Visibility gaps:** techniques with no telemetry (e.g., missing PowerShell logging, no cloud audit events, unmonitored K8s).
- **Time-to-tune/retest:** days to deploy improved detection and validate regression.
- **Residual risk:** gaps accepted by leadership with compensating controls.

---

## 6. Scoring, Prioritization & Business Impact

**CVSS** communicates technical severity (base score + temporal/environmental if justified), but it is not a complete risk score. Combine:

- **Technical severity** (CVSS v4.0/v3.1), exploitability (EPSS/KEV threat intel), exploit prerequisites, and proof of exploitability.
- **Business impact** (data sensitivity, financial/regulatory, availability, safety, reputation, customer trust).
- **Asset criticality and exposure** (internet-facing, Tier-0, production vs test).
- **Control effectiveness** (detection, segmentation, MFA, monitoring, response).
- **Remediation cost/effort and dependencies**; quick wins vs structural changes.

**Severity guidance (example):**

- **Critical:** Domain/tenant admin compromise, unauthenticated internet RCE on crown-jewel/production, customer data/systemic risk, destructive capability, active exploitation observed.
- **High:** Privileged credential theft/access, auth bypass/MFA bypass at scale, sensitive data access, significant lateral movement, critical BEC path.
- **Medium:** Limited-scope access/misconfiguration with meaningful impact or chained risk, weaker detection.
- **Low/Info:** Hygiene/defense-in-depth improvements with low direct impact.

Avoid inflating counts or severity to appear valuable, and avoid flooding with scanner noise. Every finding should explain **why it matters to this organization**. Where a finding requires a chain, show the chain and which single control would break it.

---

## 7. Report Structure & Writing Standards

### Report Sections

1. **Cover page / classification:** client, engagement type, dates, version, classification, distribution, author/QA.
2. **Executive summary (1–2 pages):** context, objectives, scope, overall risk posture, top 3–5 risks, what worked well, key themes, high-level recommendations. Written for executives who may not read technical detail.
3. **Engagement details:** scope/exclusions, timeline, methodology/frameworks, rules of engagement, tools, limitations, assumptions, data handling.
4. **Attack narrative / kill chain:** how an adversary could or did move from initial access to objectives; what was detected/blocked/delayed; include a diagram. Distinguish **red team narrative** from **vulnerability findings**.
5. **Detection & response assessment:** what SOC/EDR/IdP/email/cloud detected, alert quality, response timeline, missed opportunities, purple-team results.
6. **Findings:** prioritized, with unique IDs, title, severity (with rationale), affected assets, category/CWE/ATT&CK mapping, description (root cause/mechanics), evidence/reproduction, business impact, remediation (specific + priority + owner), detection guidance, references. Include retest status if applicable.
7. **Recommendations / roadmap:** quick wins (0–30 days), short-term (30–90), strategic (90+), ownership and measurable success criteria. Tie to themes rather than only individual findings.
8. **Appendices:** detailed scope, tooling/versions, command logs/evidence index, cleanup manifest, deconfliction details, ATT&CK coverage, test cards, references, glossary.

### Finding Writing Checklist

- **Title:** specific: “Kerberoastable service account `svc-sql` has weak password and Domain Admin-equivalent database rights” not “Weak password.”
- **Root cause:** configuration/architecture/code flaw; why it exists and why controls missed it.
- **Reproduction:** enough detail for a competent engineer to verify safely; include exact commands and constraints.
- **Evidence:** logs/screenshots/hashes redacted appropriately; state observed vs inferred.
- **Impact:** business/technical consequences if exploited by a real adversary, including cascading impact and detection/response gaps.
- **Remediation:** concrete actions (config/ACL change, patch, MFA, segmentation, logging, process change), priority, dependencies, validation approach—not just “restore best practices.”
- **References:** vendor docs, CVE/NVD, MITRE ATT&CK, RFCs, internal policies.

### Quality Assurance & Confidentiality

- Peer review for technical accuracy, reproducibility, grammar, consistent severity, and redaction.
- Verify all referenced assets/IPs/commands; remove stray tokens/passwords from report and metadata.
- Mark classification (Confidential/Client Confidential) and encrypt delivery; use secure transfer, expiration/revocation, and secure deletion per retention policy.
- Executive summary should be honest about limitations (time, scope, test coverage, unvalidated findings, environmental constraints).

---

## 8. Cleanup, Retesting & Program Improvement

### Cleanup & Closeout

1. **Cleanup manifest:** list every artifact, credential, role, file, service, task, key, ACL, template, GPO, certificate, cloud object, and infrastructure component created or modified, with cleanup status/approver and verification.
2. **Revoke/rotate:** remove temporary users/keys/secrets/sessions, revoke test app consents, delete test roles/webhooks/functions, restore configurations/ACLs/templates, confirm no persistent access remains.
3. **Verify independently:** enumerate again (not just trust the delete command), compare against baselines, reboot/test where safe, and have client confirm critical systems healthy.
4. **Closeout:** deliver final report, evidence index, cleanup verification, and deconfliction summary; hold hotwash/readout with red, blue, and stakeholders; record lessons learned and follow-up actions.

### Retesting & Remediation Validation

- **Retest criteria agreed in advance:** exact original reproduction path(s), expected controls, evidence required, and pass/fail definition.
- **Validate fixes beyond the single command:** e.g., if password was changed, check related accounts/hashes/kerberos keys; if MFA was added, test policy applicability and session revocation; if ACL removed, check inherited/sibling ACLs and other paths.
- **Don't prematurely declare fixed** because one exploit fails; check whether alternate path/tool/version still works. Document residual risk if partially mitigated.
- **Track:** remediation SLA adherence, reopen rate, recurring finding themes, control coverage improvement, and time-to-detect/response trend.

### Templates

**Finding record (Markdown/YAML skeleton):**

```yaml
id: FIND-001
title: "Example finding title with asset and impact"
severity: "High"
affected_assets: ["host.example.test", "tenant/app-id"]
category: "Identity / Misconfiguration"
cwe: "CWE-79"
attack: ["T1078", "T1556"]
status: "Open"
evidence:
  - "evidence/findings/FIND-001/output.txt"
description: "Root cause and mechanics..."
reproduction: "Exact safe steps..."
impact: "Business and technical impact..."
remediation: "Specific remediation and validation..."
references: []
```

**Cleanup manifest columns:** `artifact_id`, `asset`, `type`, `path/identifier`, `created_by`, `created_at`, `cleanup_command`, `verified_by`, `verified_at`, `notes`.

**Status update template:** completed since last update; current objective/status; blockers; critical findings; planned next actions; deconfliction requests; scope/change requests.

**Retest plan template:** original finding ID(s), exact reproduction path, prerequisites/safety, expected fixed behavior, evidence to capture, pass/fail criteria, retest date/operator/reviewer.

---

## 9. Purple-Team & Reporting Lab Exercises

1. Take a lab AD/cloud finding; write a complete finding record with root cause, evidence, ATT&CK mapping, business impact, and remediation. Peers review for clarity and reproducibility.
2. Build a 5-test purple-team plan using Atomic Red Team/Caldera tests; create test cards; execute in an isolated lab with Sysmon/EDR/SIEM; record detection coverage, MTTD, gaps, and tuning changes.
3. Convert three Sigma rules to your SIEM query language; version them in git; run tests and measure false positives against baseline lab activity.
4. Create an ATT&CK Navigator layer JSON for tested/covered/gap techniques and validate it renders.
5. Draft an executive summary and technical report from a sample engagement dataset; assess whether an executive and engineer can both act on it.
6. Rehearse emergency stop, critical-finding escalation, cleanup verification, and closeout meeting using a tabletop scenario.

---

## References

- MITRE ATT&CK — [Framework](https://attack.mitre.org/) & [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- MITRE Center for Threat-Informed Defense — [Adversary Emulation Library / Resources](https://ctid.mitre.org/)
- NIST SP 800-115 — [Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- OWASP — [Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- FIRST — [CVSS v4.0 Specification](https://www.first.org/cvss/v4-0/) & [EPSS](https://www.first.org/epss/)
- CISA — [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- Red Canary — [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) & [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- MITRE — [Caldera](https://github.com/mitre/caldera)
- SigmaHQ — [Sigma](https://github.com/SigmaHQ/sigma)
- Microsoft Learn — [Microsoft Incident Response / incident handling guidance](https://learn.microsoft.com/en-us/security/operations/incident-response-playbooks)
- SANS — [Incident Handler's Handbook / PICERL](https://www.sans.org/white-papers/33901/)
