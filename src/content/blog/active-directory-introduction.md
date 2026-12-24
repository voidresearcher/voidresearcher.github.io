---
title: "Active Directory Introduction: Architecture, Authentication & Security"
description: "Foundational guide to Active Directory Domain Services (AD DS) architecture: directory partitions, forests, domains, FSMO roles, protocol stack (DNS, LDAP, Kerberos, NTLM, SMB), security boundaries, and the series roadmap."
pubDate: 2026-07-26
series: "Active Directory"
part: 0
order: 0
tags:
  - Active Directory
  - Windows
  - Red Team
  - Active Directory Security
  - Kerberos
category: "Active Directory"
featured: false
---

Modern Windows enterprise networks rely on **Active Directory Domain Services (AD DS)** as their centralized identity, authentication, authorization, and configuration plane. Rather than managing local accounts and policies independently on thousands of endpoints, AD DS stores objects in a replicated, hierarchical directory database (`NTDS.dit`) hosted on Domain Controllers (DCs).

For both offensive security researchers and defenders, AD DS is uniquely high-impact: **identity is the effective network perimeter**. Most real-world domain compromises do not exploit memory corruption inside a Domain Controller—they abuse legitimate directory protocols, authentication flows, delegation rights, and access-control misconfigurations.

---

## Core Logical Architecture

AD DS separates **logical organization** (how objects are grouped and governed) from **physical topology** (how replication and authentication traffic move across networks and sites).

```text
Forest (Primary Security Boundary)
  ├─ Schema & Global Configuration (shared across entire forest)
  ├─ Tree A: corp.local (Forest Root Domain)
  │    ├─ Domain Controllers (OU)
  │    ├─ Servers (OU) ──> GPO linked
  │    └─ Workstations (OU)
  │         └─ Child Domain: eu.corp.local
  └─ Tree B: acquired.net (Separate DNS namespace, same forest)
```

- **Forest:** The **true security boundary** in Active Directory. All domains in a forest share the same Schema, Configuration partition, and implicit two-way transitive trusts. A compromise of a child domain should be treated as a potential path to forest-wide compromise (for example, via SID History injection or Enterprise Admin escalation).
- **Domain:** An **administrative and replication boundary** holding its own Domain Naming Context (`DC=corp,DC=local`), password policies, and security principals (users, computers, groups).
- **Tree:** One or more domains sharing a contiguous DNS namespace.
- **Organizational Unit (OU):** A container inside a domain used solely for **delegating administrative tasks** and **linking Group Policy Objects (GPOs)**. OUs are not security boundaries on their own.

---

## Directory Partitions (Naming Contexts)

Every Domain Controller stores its database in `%SystemRoot%\NTDS\NTDS.dit`, divided logically into replicated **Naming Contexts (partitions)**:

| Partition | Scope | Contents |
|---|---|---|
| **Domain** (`DC=corp,DC=local`) | Replicated to all DCs in the domain | Users, computers, groups, OUs, GPO containers, passwords/hashes |
| **Configuration** (`CN=Configuration,...`) | Forest-wide | Sites, subnets, replication topology, AD CS templates & enrollment services |
| **Schema** (`CN=Schema,...`) | Forest-wide | Definitions of every object class and attribute allowed in AD |
| **Application (DNS)** (`DC=DomainDnsZones,...`) | Configurable (usually domain/forest DNS servers) | AD-integrated DNS records (`SRV`, `A`, `PTR`) |

**Global Catalog (GC):** DCs designated as Global Catalog servers hold a full copy of their own domain partition plus a **read-only, partial attribute set** of every other domain in the forest, enabling cross-domain searches on TCP `3268` (LDAPS `3269`).

---

## FSMO Roles (Flexible Single Master Operations)

AD DS uses multi-master replication for ordinary changes, but five operations require a single authoritative owner to prevent conflicts:

- **Forest-wide (1 per forest):**
  - *Schema Master* — handles updates to the AD schema.
  - *Domain Naming Master* — controls adding/removing domains and application partitions.
- **Domain-wide (1 per domain):**
  - *PDC Emulator* — authoritative time source, password change synchronization, account lockouts, GPO editing.
  - *RID Master* — allocates blocks of Relative Identifiers (RIDs) so DCs generate unique SIDs.
  - *Infrastructure Master* — updates cross-domain group membership references (when not co-located improperly with GC in multi-domain forests).

---

## Protocol Stack & Port Map

Every AD engagement—and every defensive firewall or detection rule—centers on a small set of core protocols:

| Protocol | Default Port(s) | Role in Active Directory |
|---|---|---|
| **DNS** | `53` TCP/UDP | Service location via `SRV` records (`_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp.<domain>`) |
| **LDAP / LDAPS** | `389` / `636` TCP | Directory querying, object enumeration, GPO/AD CS attribute lookups |
| **Global Catalog** | `3268` / `3269` TCP | Forest-wide partial-attribute queries |
| **Kerberos** | `88` TCP/UDP | Primary ticket-based authentication (`AS-REQ`/`TGS-REQ`) |
| **Kerberos kpasswd** | `464` TCP/UDP | Password changes and resets |
| **SMB** | `445` TCP | `SYSVOL` & `NETLOGON` shares (GPOs, logon scripts), named pipes, lateral movement |
| **MSRPC / EPM** | `135` TCP + dynamic `49152–65535` | Directory replication (`DCSync`/DRSUAPI), service control, WMI/DCOM |

---

## Identity, Authorization & Common Attack Classes

Every security principal in AD carries a **Security Identifier (SID)** (e.g., `S-1-5-21-<domain>-<RID>`). Well-known RIDs like `500` (built-in Administrator), `512` (Domain Admins), and `519` (Enterprise Admins) remain consistent across deployments.

Authorization combines two mechanisms:
- **Access Tokens** — issued at logon with the user's SID, group SIDs, and privileges.
- **Discretionary Access Control Lists (DACLs)** — attached to AD objects specifying which principals hold permissions such as `GenericAll`, `WriteDacl`, `WriteProperty`, or extended rights like `DS-Replication-Get-Changes-All`.

Understanding these mechanics directly explains why AD attack classes exist:

- **Kerberos & NTLM Abuse:** [Kerberoasting & AS-REP Roasting](/blog/kerberoasting-and-asrep-roasting/) abuse service ticket encryption and missing pre-authentication; NTLM relay abuses challenge-response forwarding.
- **ACL & Delegation Abuse:** Over-permissioned ACEs (`WriteDacl`, `ForceChangePassword`, `GenericWrite`) and unconstrained/constrained/resource-based delegation allow impersonation chains.
- **Replication & Forgery:** Holding `DS-Replication-Get-Changes` + `DS-Replication-Get-Changes-All` permits **DCSync** (extracting the `krbtgt` hash to forge Golden Tickets).
- **AD CS Misconfigurations:** Vulnerable certificate templates (ESC1–ESC13) allow domain users to request certificates authenticating as privileged accounts.

---

## Series Roadmap

1. **Part 0 (this article):** Active Directory Architecture, Partitions & Protocol Stack
2. **Part 1:** [Active Directory Under the Hood: What Actually Happens During Domain Authentication](/blog/active-directory-domain-authentication/)
3. **Part 2:** [Attacking Active Directory Authentication: Kerberoasting & AS-REP Roasting](/blog/kerberoasting-and-asrep-roasting/)
4. **Companion Playbook:** [Ch. 09 — Active Directory Architecture & Enumeration](/playbook/09-active-directory-architecture-and-enumeration/) and [Ch. 10 — Active Directory Attacks & Abuse](/playbook/10-active-directory-attacks-and-abuse/)

### Prerequisites & Study Approach

Basic networking (TCP/IP, DNS, routing), Windows fundamentals, and command-line familiarity are enough to follow the series. Each article prioritizes the same five questions: *what problem does this component solve, how does it work internally, where does it get misconfigured, how can it be abused, and how do defenders detect and harden it?*

---

## References

- Microsoft Learn — [Active Directory Domain Services Overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview)
- Microsoft Learn — [Active Directory Technical Specification (`[MS-ADTS]`)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/)
- Microsoft Learn — [Active Directory Security Best Practices (Security Boundaries)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory)
- Microsoft Learn — [Active Directory Replication Concepts & FSMO Roles](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/fsmo-roles)
- RFC 4120 — [The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/rfc/rfc4120)
