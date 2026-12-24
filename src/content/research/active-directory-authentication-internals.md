---
title: "Active Directory Domain Authentication: Kerberos & NTLM Internals"
description: "Protocol-level breakdown of DNS SRV discovery, Kerberos TGT/TGS ticket exchanges, NTLM challenge-response flows, and AD attack-surface implications."
pubDate: 2026-10-17
category: "Active Directory Security"
status: "published"
tags: ["active-directory", "kerberos", "ntlm", "ldap", "domain-security"]
relatedRepo: "https://github.com/Nimesh-Nakum/AD-Attack-Defense"
relatedArticle: "/blog/active-directory-domain-authentication/"
order: 3
---

## Research Summary & Scope

Active Directory security assessments depend on cleanly separating four distinct planes: **service discovery** (AD-integrated DNS SRV records), **directory querying** (LDAP/LDAPS), **authentication** (Kerberos v5 and NTLM), and **authorization** (Kerberos PAC group memberships and object/share ACLs). Conflating these planes leads to weak threat modeling and brittle detections.

This brief synthesizes the protocol mechanics verified across the Active Directory research series and maps each architectural choice to its offensive abuse primitive and defensive telemetry signal.

---

## Protocol & Security Analysis

### 1. Service Discovery Precedes Authentication
Before sending a single credential, domain-joined endpoints query AD-integrated DNS for `_kerberos._tcp.<domain>` and `_ldap._tcp.<domain>` SRV records to locate an appropriate Domain Controller (DC) within their AD site. Manipulating DNS resolution, site links, or LLMNR/NBT-NS fallback traffic redirects authentication attempts before Kerberos or NTLM even begins.

### 2. Kerberos v5 Ticket Architecture
- **`AS-REQ` / `AS-REP` (Authentication Service Exchange)**: By default, the client sends a timestamp encrypted with its long-term key (`PA-ENC-TIMESTAMP`) to prove password knowledge without transmitting the secret. On success, the KDC issues a **Ticket Granting Ticket (TGT)** encrypted with `krbtgt` keys. If `UF_DONT_REQUIRE_PREAUTH` is set, the KDC skips pre-authentication and returns an encrypted `AS-REP` blob immediately—the architectural root cause of **AS-REP Roasting**.
- **`TGS-REQ` / `TGS-REP` (Ticket Granting Service Exchange)**: The client presents its TGT and requests a Service Ticket (ST) for a specific `servicePrincipalName` (SPN). The KDC encrypts the ticket's `enc-part` using the **target service account's secret key** without checking service authorization. Any authenticated domain user can therefore request and crack tickets offline (**Kerberoasting**), especially when RC4 (`etype 23`) remains enabled.
- **Privilege Attribute Certificate (PAC)**: Embedded inside Kerberos tickets and signed by both the server key and `krbtgt` key, carrying the user's SID and group memberships so target services can authorize locally without querying the DC on every access check.

### 3. NTLM Challenge-Response Flow
NTLM operates as a three-message symmetric exchange (`NEGOTIATE_MESSAGE` → `CHALLENGE_MESSAGE` → `AUTHENTICATE_MESSAGE`) validated by the Domain Controller over Netlogon RPC (`MS-NRPC`). Because NTLM lacks mutual authentication and does not bind the server's identity cryptographically unless **Extended Protection for Authentication (EPA)** and **SMB/LDAP signing** are enforced, captured responses can be relayed to other services accepting NTLM authentication.

---

## Defensive Telemetry & Hardening Matrix

| Surface | Key Event IDs / Signals | Primary Hardening Control |
|---|---|---|
| AS-REP Roasting | Security `4768` (`PreAuthType: 0`) | Remove `DONT_REQ_PREAUTH` across all accounts |
| Kerberoasting | Security `4769` (`Ticket Encryption Type: 0x17`, high request rate) | Use gMSAs / 25+ char service passwords; enforce AES (`etype 17/18`) |
| NTLM Relay & PtH | Security `4624` (Logon Type `3`, `NtLmSsp`), `4776` | Enforce SMB signing, LDAP signing + channel binding (EPA), and Tier-0 PAWs |
| Unauthorized Replication | Security `4662` (replication GUIDs `1131f6aa`/`1131f6ad`) | Restrict `DS-Replication-Get-Changes(-All)` to Domain Controllers only |

---

## References

- **RFC 4120** — *The Kerberos Network Authentication Service (V5)*
- **RFC 4757** — *The RC4-HMAC Kerberos Encryption Types Used by Microsoft Windows*
- **MS-NLMP** — *NT LAN Manager (NTLM) Authentication Protocol*
- **MS-PAC** — *Privilege Attribute Certificate Data Structure*

---

## Linked Material

- [Active Directory Under the Hood — Domain Authentication](/blog/active-directory-domain-authentication/)
- [Active Directory Introduction](/blog/active-directory-introduction/)
- [AD-Attack-Defense Study Reference (GitHub Fork)](https://github.com/Nimesh-Nakum/AD-Attack-Defense)
