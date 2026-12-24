---
title: "Phishing, Social Engineering & Human-Layer Attacks"
description: "Authorized human-layer red team playbook: pretext design, OSINT, email infrastructure and DMARC/SPF/DKIM, GoPhish campaigns, Evilginx MFA/session capture, vishing/smishing, OAuth consent and MFA fatigue, safety controls, metrics, detection, and references."
chapter: 13
phase: "Human & Social Engineering"
difficulty: "intermediate"
order: 13
tags: ["phishing", "social-engineering", "gophish", "evilginx", "email", "mfa", "oauth", "opsec"]
---

## Operational Objective

Human-layer testing evaluates whether **people, email gateways, identity controls, helpdesk procedures, and incident-response workflows** resist realistic pretexts. Success is not merely “a user clicked”; the useful findings are which **controls failed, which detections fired, how fast the organization reported/responded, and whether session or credential capture bypassed MFA**. Every activity must stay inside written authorization and minimize harm to employees.

---

## 1. Authorization, Safety & Rules of Engagement

Before touching a real tenant or employee population, confirm:

- **Written authorization** explicitly covers phishing/social engineering, target domains/email addresses/personas, dates/times, approved infrastructure/domains, and any permitted credential or session capture.
- **Prohibited pretexts:** impersonating law enforcement, medical emergencies, executives in ways that could trigger real financial/legal harm, fake terminations, or threats—unless explicitly approved with HR/legal and safeguards. Avoid content that could cause psychological distress.
- **Credential handling:** prefer capturing only a test password/hash or synthetic token; never use real personal passwords, reuse them, or store them unencrypted. If a real credential/session is captured, stop scope creep, secure it, notify the client emergency contact immediately per RoE, and do not access data beyond authorized proof.
- **Emergency stop:** named contacts, phone numbers, deconfliction channel, and stop phrase; ability to pause landing pages/SMTP/redirectors within minutes. Test the kill switch before launch.
- **Data minimization/retention:** collect only fields required for the test (user ID, timestamp, click/submit events, user-agent/IP where agreed); encrypt at rest; delete or transfer to client per retention schedule.
- **Employee support:** agree on reporting path with SOC/helpdesk/user awareness; ensure users who report suspicious emails get positive feedback; make the debrief educational, not punitive.
- **Legal/privacy:** comply with local privacy, labor, telecom, and anti-spam laws; regional works councils/employee agreements may apply; coordinate with legal/HR.

Document the campaign in an **activity log** with timestamps, operator, targets, domains, templates, links, and test results for deconfliction.

---

## 2. Human Risk Model & Social Engineering Taxonomy

Social engineering targets **trust, authority, urgency, reciprocity, curiosity, fear, social proof, and cognitive load**. Effective pretexts are contextually accurate, plausible for the target’s role, and ask for a small, normal action (open a document, sign in to a familiar portal, confirm a delivery, check a shared file, approve an MFA request).

| Technique | Channel | Example Scenario | Primary Controls |
|---|---|---|---|
| **Phishing** | Email | “Shared invoice” link to credential/session capture | Email gateway, DMARC, link isolation, user reporting |
| **Spear Phishing** | Email | Role-specific file from known vendor, referencing real project | DMARC, external sender tag, attachment sandboxing, user awareness |
| **Whaling** | Email | Executive/board request or finance workflow | Callback verification, dual approval, executive awareness |
| **Business Email Compromise (BEC)** | Email | Vendor payment change, thread hijack, gift card request | DMARC, external tagging, payment change controls, MFA |
| **Vishing** | Voice | IT helpdesk “MFA reset” or “VPN issue” | Callback verification, helpdesk identity checks, caller ID reputation |
| **Smishing** | SMS/chat | “Package held” / “password expires” link | Mobile threat defense, DNS filtering, user awareness |
| **Quishing (QR phishing)** | Email/print/poster | QR code to mobile sign-in page | Mobile device controls, user awareness, QR decode/sandbox |
| **Callback phishing** | Email → phone | “Invoice/charge” with support number leading to remote-access tool | Helpdesk scripts, payment verification, EDR controls |
| **Adversary-in-the-Middle (AiTM)** | Web proxy | Familiar login page captures session cookie and bypasses MFA | Phishing-resistant MFA (FIDO2), token protection, conditional access |
| **OAuth consent phishing** | Web/email | Malicious app asks for mail/file permissions; user consents | App consent policies, admin consent workflow, app governance |
| **MFA fatigue/push bombing** | Authentication prompts | Repeated push prompts until user approves | Number matching, passwordless/FIDO2, rate limiting, conditional access |
| **Device-code / token phishing** | Web | Fake device login flow leads victim to authorize attacker session | Conditional access, device compliance, user awareness, token protection |
| **Baiting / USB drop** | Physical | Labeled USB in parking lot or delivered package | Endpoint DLP/USB block, user reporting, physical security (see Chapter 16) |
| **Tailgating / pretexting** | Physical | Deliverer, IT technician, fire inspection | Badge/biometric access, visitor escorts, verification |
| **Deepfake / voice cloning** | Voice/video | Executive asks for urgent payment or credential reset | Out-of-band verification, transaction controls, dual approval |
| **Watering hole** | Web | Compromised industry site or ad network targets visitors | Web filtering, browser patching, isolation, threat intel |
| **Supply chain** | Third party | Compromised vendor account/tool delivers payload | Vendor risk management, software allow-listing, egress controls |

**Human-layer root cause categories:** missing/weak MFA or consent control, unfamiliar sign-in workflow, lack of callback verification, poor external-sender identification, email gateway gaps, outdated user training, or helpdesk identity verification weakness. Report these—not “user failed.”

---

## 3. OSINT & Pretext Research

Use only public or authorized sources; do not access private data, breach dumps, or social accounts beyond scope. Collect:

- Email format and naming conventions from public docs/press releases/job postings (e.g., `first.last`, `finitial`), role names, org chart, offices, vendors, travel/conference schedules, current projects, and recent press.
- Mail infrastructure: MX, SPF/DKIM/DMARC records, external mail gateways, proofpoint/mimecast/etc.; webmail and SSO portals; VPN/VDI portals; password reset pages.
- Public file metadata and document authors from approved websites; job ads listing apps/EDR/helpdesk ticketing; social posts mentioning tools/vendors.
- Validation of addresses/people through approved methods; never assume every address format is valid.

```bash
# DNS/mail posture reconnaissance (authorized domain)
dig +short MX example.com
dig +short TXT example.com
dig +short TXT _dmarc.example.com
dig +short TXT default._domainkey.example.com
dig +short TXT selector1._domainkey.example.com
dig +short TXT selector2._domainkey.example.com
openssl s_client -starttls smtp -connect mail.example.com:587 -servername mail.example.com

# Public web/file discovery helpers (use within scope)
theHarvester -d example.com -b bing -l 200
waybackurls example.com | head -100
gau example.com | grep -Ei '\.(pdf|xlsx?|docx?|pptx?)$' | sort -u
```

**Pretext design template:** identity/role, reason for contact, familiarity/source of context, requested action, urgency/pressure, expected normal workflow, landing page/payload, success metric, abort criteria. Have a second operator review for typos, unrealistic domain/link, implausible language, broken branding, and unintended distress.

---

## 4. Email Authentication & Sending Infrastructure

### SPF, DKIM, DMARC Basics

- **SPF** lists authorized sending IPs/mechanisms: `v=spf1 include:_spf.provider.example -all`. Receivers check the envelope sender (`MAIL FROM`) domain; alignment with visible From matters for DMARC.
- **DKIM** signs selected headers/body with a private key; public key in `<selector>._domainkey.domain`; receivers validate signature and `d=` alignment.
- **DMARC** (`_dmarc.domain`) tells receivers what to do when SPF/DKIM fail alignment: `p=none|quarantine|reject`, `rua` reporting address, `pct`, `adkim/saspf` alignment, `fo`, `rf`, `ri`. DMARC protects the exact domain (and subdomains depending on `sp`/alignment); lookalike/typosquatted domains are separate.
- Use **dedicated lookalike/test domains** for authorized campaigns, never spoof the client's primary domain unless explicitly permitted and agreed with the gateway/blue team. Follow domain registration/TLS/DNS ownership rules.

```bash
# Verify your authorized campaign domain
dig +short A mail.example-campaign.test
dig +short MX example-campaign.test
dig +short TXT example-campaign.test
dig +short TXT _dmarc.example-campaign.test
dig +short TXT default._domainkey.example-campaign.test
```

```bash
# Send a controlled SMTP test through an authorized relay
swaks --to test-user@example.test --from 'IT Support <it@example-campaign.test>' \
  --server smtp.example-campaign.test --helo mail.example-campaign.test \
  --auth LOGIN --auth-user '<SMTP_USER>' --auth-password '<SMTP_PASS>' \
  --header 'Subject: Authorized security awareness test' \
  --body 'This is an approved internal security test. No action required.'

# TLS inspection of submission port
openssl s_client -starttls smtp -connect smtp.example-campaign.test:587 -servername smtp.example-campaign.test

# Optional QR payload generation for quishing labs
qrencode -o lab-qr.png 'https://login.example-campaign.test/lab'
```

**Deliverability hygiene:** configure SPF, DKIM, DMARC, PTR/rDNS (if you control IPs), banner/helo matching, valid TLS certificate, unsubscribe/complaint-friendly headers as appropriate for authorized tests, and consistent link/domain reputation. A new domain may be blocked—document whether blocking is gateway policy, domain reputation, or payload/landing detection. Do not rotate domains rapidly to evade gateways without explicit approval and blue-team coordination; this can damage domain reputation and may violate RoE. Ensure you can shut down sending and purge target lists.

---

## 5. GoPhish Campaign Operations (Authorized Labs)

GoPhish is a campaign management platform (SMTP sending profiles, email templates, landing pages, target groups, tracking and reporting). Always run on isolated infrastructure, restrict admin access, and use placeholder/synthetic credentials in lab.

```bash
# Deploy in a lab via Docker (pin/verify the image tag; do not expose admin port publicly)
docker run -d --name gophish \
  -p 127.0.0.1:3333:3333 \
  -p 10.20.30.40:80:80 \
  -p 10.20.30.40:443:443 \
  -v "$(pwd)/gophish-data:/opt/gophish" \
  gophish/gophish

docker logs -f gophish
# Default admin listener is 3333; change default admin password and restrict source IPs.
# Config file (if customizing): cp config.json config.json.bak && edit admin_server/listen_url/smtp settings.
```

Typical workflow (UI or API; confirm field names in current docs):

1. **Sending profile:** SMTP host/port (587/465/25), username/password, from address/display name, envelope sender, custom headers, TLS. Send a test email to an operator-controlled lab inbox first.
2. **Email template:** subject, plain text + HTML, tracking image optional, attach only approved files. Keep a clear “approved test” marker or client-approved realistic content per RoE.
3. **Landing page:** branded sign-in or awareness page; capture only approved fields; redirect to an approved benign/awareness page after submit; disable form capture if only click metrics are needed. Store captured data securely and do not log passwords in plaintext outside the approved test.
4. **Target group:** import approved addresses with unique fields (`email`, `first_name`, `last_name`, `position`); validate duplicates and out-of-scope addresses before launch.
5. **Campaign:** set launch schedule/time window, URL, template, page, sending profile, group; monitor sends/opens/clicks/submissions/reports. Use test sends to yourself before scheduling.
6. **Stop and debrief:** disable campaign/landing page, export results, notify approved contacts, delete target/credential data per retention policy.

**Metrics that matter:** delivery rate, open/click rate (with caveats due to mail privacy/image blocking), credential/session submission rate, **report rate/time-to-report**, helpdesk call volume, and user behavior by role/department. Don't overinterpret opens; modern mail clients may proxy/pre-fetch images.

---

## 6. Evilginx & Adversary-in-the-Middle Phishing

Evilginx is a reverse-proxy phishing framework that places a **transparent proxy** between the user and the real login page. It preserves the legitimate TLS certificate/site appearance, captures credentials and session cookies/tokens, and can bypass many MFA methods by reusing the victim’s authenticated session (AiTM). It is typically limited by **phishing-resistant MFA (FIDO2/passkeys), token protection/device binding, conditional access, and session cookie protections** and may be blocked by gateway/domain reputation or browser warnings.

```bash
# Lab setup: use dedicated domain, valid TLS cert, isolated VPS/VM; do not target real users outside scope.
./evilginx -p ./phishlets
# Inside evilginx console (check current v3 command syntax):
config domain example-campaign.test
config ipv4 203.0.113.10
phishlets hostname o365 login.example-campaign.test   # replace o365 with an installed/approved phishlet
phishlets enable o365
lures create o365
lures get-url 0
sessions
sessions <session-id>
# Get cert with certbot or evilginx ACME integration (per docs):
certbot certonly --standalone -d login.example-campaign.test
```

**Operational/legal safeguards:**

- Explicit written approval for AiTM/session capture, cookie storage, and replay testing; configure phishlets only for approved identity provider; use dedicated infrastructure and TLS; never expose captured session cookies in chat/logs/reports.
- Validate that captured session cannot access data beyond the agreed proof. If a real session is captured, notify the client immediately, revoke sessions, and delete cookies.
- Confirm whether the target organization uses FIDO2/passwordless or token protection; these may stop replay and are valuable positive findings.
- Clean up: disable phishlets/lures, preserve only minimal evidence, destroy sessions/cookies, remove DNS/certs/domains if agreed.

**Defenses:** phishing-resistant MFA (FIDO2/passkeys) is the strongest control against AiTM credential/session capture; Conditional Access device compliance, token protection/device binding, session controls, continuous access evaluation, shorter token lifetimes, impossible-travel/risk signals, email link isolation, brand/new-domain controls, browser protections, and rapid session revocation. User training alone is insufficient against high-quality AiTM.

---

## 7. OAuth Consent, MFA Fatigue & Token Attacks

### OAuth Consent / Illicit Application Access

Attackers register an app that requests `Mail.Read`, `Files.ReadWrite`, `offline_access`, or similar scopes and trick a user into consenting, or compromise an existing app registration/service principal. The resulting token may persist after password change until consent is revoked/expired.

- **Testing (authorized tenancy):** use a test tenant; register a test app with minimal approved scopes; send consent link to approved test users; verify whether admin consent is required, user consent allowed/blocked, and whether conditional access/app governance detects it.
- **Enumeration/analysis tools (authorized):** `ROADtools` (`roadrecon`, `roadtx`), `AADInternals`, `GraphRunner`, `TokenTactics` (community tools; verify current support), Microsoft Graph PowerShell/CLI. Example PowerShell:
```powershell
Connect-MgGraph -Scopes 'Application.Read.All','AuditLog.Read.All'
Get-MgApplication | Select-Object DisplayName,AppId,SignInAudience
Get-MgServicePrincipal | Where-Object {$_.DisplayName -match 'test'} | Select-Object DisplayName,AppId
Get-MgOauth2PermissionGrant | Select-Object ClientId,ResourceId,Scope,ConsentType
```
- **Detection/controls:** restrict user consent (`User consent settings`), require admin consent workflow, app governance, conditional access for app sign-ins, impossible/unusual app consent alerts, audit logs (`Consent to application`, `Add service principal`, `Add app role assignment`), least privilege scopes, monitor `offline_access` and long-lived tokens, revoke grants/tokens during IR.

### MFA Fatigue / Push Bombing

Repeated MFA prompts can lead a user to approve one to stop the noise. **Number matching**, **additional context**, **passwordless/FIDO2**, **MFA rate limits**, conditional access, and user awareness reduce success. In an authorized test, simulate a bounded number of prompts to consenting lab users only; do not bombard real employees or outside working hours. Measure whether helpdesk/SOC detects and responds.

### Device Code Flow & Token Theft

Device-code phishing tricks a user into entering an attacker-supplied code at the legitimate device login page, authorizing an attacker-controlled session. Detections include device-code sign-in patterns, unusual app/user agent, token replay, and conditional access gaps. Controls: block device code flow where unnecessary, conditional access, device compliance, sign-in risk, and token protection. Treat any captured token as a sensitive credential; never use it beyond approved scope.

---

## 8. Vishing, Smishing, Deepfakes & Helpdesk Social Engineering

- **Vishing:** call targets only if approved, using disclosed caller identity or approved pretext; record only with consent/lawful basis; stop if the person becomes distressed. Common tests: helpdesk password/MFA reset, IT “security check,” vendor support. Measure identity verification: does helpdesk callback to directory number, ask challenge questions, or rely on caller ID? Passive caller-ID spoofing is disallowed on modern STIR/SHAKEN networks in many regions; use legitimate approved telecom services and comply with law.
- **Callback phishing:** email claims a charge/invoice and provides a support number; victim is convinced to run remote-access software. Controls: helpdesk/end-user verification, payment controls, blocking remote apps, EDR.
- **Smishing:** test with consenting lab users/devices or approved mobile device management; SMS gateways have anti-spam rules; do not use personal numbers.
- **Deepfakes/voice cloning:** authorized tests require legal/executive approval, careful scope, and prevention of financial/emotional harm. Realistic test: ask an employee (with prior agreement from HR/executive) to verify a payment/vendor change request using callback procedures. Never actually transfer fraudulent funds.
- **Helpdesk script hardening:** verify identity using out-of-band callback to known number, manager approval for privileged resets, ticket/case validation, hardware token/passkey enrollment requiring in-person verification, and prohibit MFA device reset based solely on caller-provided data. Monitor helpdesk resets tied to unusual IP/device/logins.

---

## 9. Campaign Safety, Data Handling & Debrief

- **Pilot first:** send to small operator-controlled or consenting group, verify link/redirect/landing page, test report button path, and confirm mail gateway behavior.
- **Live monitoring:** watch for unintended impact (e.g., real credentials submitted, user distress, helpdesk overload, out-of-scope clicks); pause if issues exceed RoE.
- **Stop/kill switch:** disable SMTP creds/campaign, take landing page down/takeover with an educational notice, revoke test domains/certs if needed. Keep logs for evidence.
- **Credential minimization:** prefer test credentials or capture only username; if real passwords/session tokens are captured, encrypt immediately, restrict access to named incident contacts, and do not test reuse/lateral movement unless explicitly authorized and separately scoped.
- **Debrief:** provide aggregate metrics by department/role (if approved), root causes, user reporting positives, detection/response timeline, and concrete improvements. Avoid shaming individuals; do not publish target names/passwords in reports.
- **Data retention:** deliver encrypted results to client and securely delete working copies; remove target lists, captured credentials, cookies, templates, and domain/infra according to agreement.

---

## 10. Detection, Hardening & Purple-Team Metrics

| Layer | High-Signal Detection / Control |
|---|---|
| Email | SPF/DKIM/DMARC enforcement (p=reject), external sender banners, lookalike domain protection, link rewriting/sandboxing, attachment detonation, URL reputation, suspicious header/routing anomalies, mass mail rate limits |
| Identity | Phishing-resistant MFA (FIDO2/passkeys), number matching, Conditional Access, device compliance, token protection, impossible-travel/risk detection, app consent restrictions/admin approval, OAuth audit alerts, session revocation, passwordless |
| Browser/endpoint | Web filtering/DNS security, browser patching/isolation, EDR for download/execution chains, ASR rules, macro blocking, USB controls, mobile threat defense |
| Human/process | Easy report button, positive reporting feedback, helpdesk callback/verification scripts, payment/vendor change dual control, executive/executive-assistant targeted training, simulated phishing program with consent |
| Response | Defined phishing triage/SOC play, email purge/search, identity session/credential revocation, user interview, tenant-wide audit, containment timeline |

**Metrics:** click rate, credential/session submission rate, report rate and median time-to-report, helpdesk call rate, false-positive burden, repeat clickers, MFA bypass success, and **time-to-revoke** for captured sessions. Compare against baseline and control groups if agreed; avoid incentives that encourage hiding/reporting suppression.

**Lab exercises (isolated/authorized):**
1. Build SPF/DKIM/DMARC records for a lab domain; inspect authentication results with `swaks`/test mailbox.
2. Run a GoPhish campaign to your own lab mailbox/users; measure click/report and clean up.
3. Deploy Evilginx with a lab IdP (or test tenant) and show which MFA method stops session replay; document token/session protections.
4. Test consent phishing in a test Microsoft 365 tenant with admin consent restricted; audit consent events and revoke grants.
5. Write a phishing triage playbook with email search queries, identity revocation steps, and user communication templates.

---

## References

- MITRE ATT&CK — [T1566: Phishing](https://attack.mitre.org/techniques/T1566/), [T1598: Phishing for Information](https://attack.mitre.org/techniques/T1598/), [T1621: Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/), [T1550.004: Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/)
- GoPhish — [Official Documentation](https://docs.getgophish.com/) and [GitHub](https://github.com/gophish/gophish)
- Evilginx — [Official Documentation](https://help.evilginx.com/)
- Microsoft Learn — [SPF, DKIM, DMARC in Microsoft 365](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/email-authentication-about) and [Set up SPF/DKIM/DMARC](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/email-authentication-spf-configure)
- RFC 7208 — [Sender Policy Framework (SPF)](https://www.rfc-editor.org/rfc/rfc7208), RFC 6376 — [DKIM](https://www.rfc-editor.org/rfc/rfc6376), RFC 7489 — [DMARC](https://www.rfc-editor.org/rfc/rfc7489)
- Microsoft Learn — [Configure user consent to applications / Entra ID](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent)
- Microsoft Learn — [Conditional Access / authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths)
- CISA — [Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf) and [More Than a Password / MFA](https://www.cisa.gov/MFA)
- NIST SP 800-63B — [Digital Identity Guidelines: Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html)
- Microsoft Learn — [Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants)
- GoPhish — [Docker Deployment](https://docs.getgophish.com/user-guide/installation) and [GitHub](https://github.com/gophish/gophish)
- `swaks` — [SMTP Swiss Army Knife](https://github.com/jetmore/swaks)
- `qrencode` — [QR Code encoder](https://fukuchi.org/works/qrencode/)
