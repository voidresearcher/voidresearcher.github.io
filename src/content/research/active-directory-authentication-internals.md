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

### 4. Key Derivation, Ticket Encryption, and What Is Actually Cracked
Kerberos does not encrypt every field with the same key. Keeping the pieces distinct prevents several common analysis errors:

- **AS-REP `ticket` vs. outer `enc-part`:** The TGT is encrypted with the `krbtgt` long-term key. The AS-REP outer `enc-part` (which carries the client/TGS session key) is encrypted with the user's long-term key derived from their password. An attacker with no password can request the outer `enc-part` for an account lacking pre-authentication and perform offline guesses against it.
- **TGS-REP `ticket` vs. outer `enc-part`:** The service ticket (`ticket` field) has an `enc-part` encrypted with the target service account's long-term key, while the TGS-REP outer `enc-part` (carrying the client/service session key) is encrypted with the TGS session key. Kerberoasting attacks the service-ticket `enc-part`, not the outer response part or the session key.
- **Key-usage numbering:** RFC 4120 assigns usage 2 to ticket encrypted parts, 3 to the AS-REP outer `enc-part`, and 8/9 to TGS-REP outer `enc-part` variants. RFC 4757's RC4-HMAC message-type table instead labels the AS-REP/TGS ticket as `T = 2` and encrypted parts as `T = 8`. Implementations follow the relevant specification and algorithm; analysts should not assume the constants are interchangeable across RC4 and AES.
- **RC4-HMAC (`etype 23`):** The long-term key is `MD4(UTF-16LE(password))` — effectively the NT hash — with no salt or stretching. This makes it fast to guess offline and links Kerberos ticket cracking to NTLM hash cracking.
- **AES (`etype 17/18`):** Keys are derived from the password through PBKDF2-HMAC-SHA1 (4,096 iterations by default on Windows) using a salt formed from the realm and username, followed by Kerberos key derivation. Ticket cracking is therefore orders of magnitude slower per guess, but weak service-account passwords remain crackable.
- **PAC and authorization:** A PAC carries SID and group information and is protected by KDC signatures. In Active Directory, the KDC signs the PAC with the service account's key and with the `krbtgt` key; services can validate those signatures to detect forged or altered PAC data. Attack paths that forge tickets or alter PAC contents therefore interact with key material and signature validation, not just ticket encryption.

### 5. Kerberos Abuse Surfaces Beyond Offline Cracking
- **Kerberoasting (T1558.003):** Any authenticated domain user can request a service ticket for an SPN; when the service ticket is encrypted with a crackable long-term key (especially RC4), the ticket can be attacked offline. gMSAs and computer accounts use long random rotating secrets and are poor cracking targets, but SPNs on human-managed service accounts remain the primary risk.
- **AS-REP roasting (T1558.004):** Accounts with `DONT_REQ_PREAUTH` let an unauthenticated requester obtain an AS-REP outer `enc-part` encrypted with the user's password-derived key, enabling offline guessing without failed logon events.
- **NTLM relay and pass-the-hash:** NTLMv2 responses do not bind to the target server identity by default. Signing (SMB/LDAP) and Extended Protection for Authentication/channel binding stop relay; stolen NT hashes enable pass-the-hash because NTLMv2 key derivation consumes the NT hash directly.
- **Ticket theft and delegation:** TGTs and service tickets in memory remain valuable even when passwords are strong; TGT theft enables pass-the-ticket, and unconstrained/constrained/resource-based delegation creates impersonation paths.

### 6. Telemetry Interpretation & Limits
Event IDs are indicators, not verdicts:

- **4768** records TGT issuance (including pre-authentication and encryption-type fields); a spike from one source against many usernames suggests spraying or AS-REP enumeration, while `PreAuthType = 0` can indicate an account with pre-authentication disabled.
- **4769** records service-ticket requests; RC4 (`0x17`) requests for user accounts with SPNs are the classic Kerberoasting signal, but legacy applications legitimately use RC4. Correlate requester account, source IP, SPN rarity, and volume.
- **4771** records pre-authentication failures and can help identify guessing/enumeration, while **4776** records NTLM credential validation on the authority (DC or local machine).
- **4662** with replication GUIDs, **4624** logon type 3, and process-access telemetry complement protocol events; none is reliable in isolation.
- **Logger and protocol caveats:** audit policy must be enabled for relevant subcategories, log collection must be complete, and event fields can vary by Windows version. Absence of an event is not proof of absence of activity; visibility gaps exist on non-domain-joined hosts, network devices, and before logging is configured.

### 7. Hardening Priorities
Remove `DONT_REQ_PREAUTH`, migrate SPN-bearing accounts to gMSAs or long random secrets, enforce AES and disable RC4 where compatibility allows, restrict privileged service accounts, require SMB/LDAP signing and channel binding, protect Tier-0 credentials, monitor ticket-request anomalies, and tier administrative access so a single workstation compromise does not yield domain-wide ticket or NTLM abuse.

---

## Defensive Telemetry & Hardening Matrix

| Surface | Key Event IDs / Signals | Primary Hardening Control |
|---|---|---|
| AS-REP Roasting | Security `4768` (`PreAuthType: 0`) | Remove `DONT_REQ_PREAUTH` across all accounts |
| Kerberoasting | Security `4769` (`Ticket Encryption Type: 0x17`, high request rate) | Use gMSAs or long unique random service-account secrets; enforce AES (`etype 17/18`) where compatible |
| NTLM Relay & PtH | Security `4624` (Logon Type `3`, `NtLmSsp`), `4776` | Enforce SMB signing, LDAP signing + channel binding (EPA), and Tier-0 PAWs |
| Unauthorized Replication | Security `4662` (replication GUIDs `1131f6aa`/`1131f6ad`) | Restrict `DS-Replication-Get-Changes(-All)` to Domain Controllers only |

---

## References

- **RFC 4120** — *The Kerberos Network Authentication Service (V5)* — https://www.rfc-editor.org/rfc/rfc4120
- **RFC 4757** — *The RC4-HMAC Kerberos Encryption Types Used by Microsoft Windows* — https://www.rfc-editor.org/rfc/rfc4757.txt
- **MS-NLMP** — *NT LAN Manager (NTLM) Authentication Protocol* — https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/
- **MS-PAC** — *Privilege Attribute Certificate Data Structure*
- **MS-NRPC** — *Netlogon Remote Protocol* (Netlogon pass-through validation)
- **Microsoft Learn** — *Kerberos authentication overview* — https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview
- **Microsoft Learn** — *Visit and compare Windows Security event IDs 4768, 4769, 4771*
- **MITRE ATT&CK** — T1558.003 (Kerberoasting), T1558.004 (AS-REP Roasting), T1550.002 (Pass the Hash)

---

## Linked Material

- [Active Directory Under the Hood — Domain Authentication](/blog/active-directory-domain-authentication/)
- [Active Directory Introduction](/blog/active-directory-introduction/)
- [AD-Attack-Defense Study Reference (GitHub Fork)](https://github.com/Nimesh-Nakum/AD-Attack-Defense)
