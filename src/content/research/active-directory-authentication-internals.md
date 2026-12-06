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

## Research Summary

Active Directory security assessments depend on distinguishing **discovery** (DNS SRV records), **directory querying** (LDAP), **authentication** (Kerberos / NTLM), and **authorization** (PAC group memberships and ACLs).

---

## Protocol & Security Takeaways

1. **Service Discovery Precedes Authentication**:
   - Workstations query Active Directory-integrated DNS for `_kerberos._tcp` and `_ldap._tcp` SRV records to locate an appropriate Domain Controller.
2. **Kerberos Ticket Flow**:
   - **AS-REQ / AS-REP**: Client proves knowledge of its key/password hash (pre-authentication) to obtain a Ticket Granting Ticket (TGT) encrypted with `krbtgt` keys.
   - **TGS-REQ / TGS-REP**: Client presents the TGT to request a Service Ticket (ST) encrypted with the target service account's hash—forming the architectural root cause behind **Kerberoasting** when service accounts use weak passwords and **AS-REP Roasting** when pre-authentication is disabled.
3. **NTLM Challenge-Response**:
   - Relies on a symmetric challenge-response exchange (`Negotiate -> Challenge -> Authenticate`) validated by the Domain Controller via Netlogon, exposing relay and pass-the-hash risks when signing or channel binding is absent.

---

## Linked Material

- [Active Directory Under the Hood — Domain Authentication](/blog/active-directory-domain-authentication/)
- [Active Directory Introduction](/blog/active-directory-introduction/)
- [AD-Attack-Defense Study Reference (GitHub Fork)](https://github.com/Nimesh-Nakum/AD-Attack-Defense)
