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

### Replication, Sites & Domain Controller Selection

Each domain controller holds a writable replica of its domain naming context. Ordinary changes use **multi-master replication**: originating DCs stamp updates with update sequence numbers (USNs), and conflicts are resolved deterministically rather than by a central master. The Schema and Configuration partitions replicate forest-wide, while application partitions can have their own replication scope.

- **Sites and subnets** map IP ranges to topology so clients and DCs prefer nearby services. Domain-joined clients use DNS `SRV`/site records and the DC Locator to find an available DC in their site, falling back to other sites when needed.
- The **Knowledge Consistency Checker (KCC)** automatically builds the replication topology. Intra-site replication is frequent and notification-driven, while inter-site replication is scheduled and compressed over site links and bridgehead servers to respect WAN constraints.
- **Read-Only Domain Controllers (RODCs)** hold a read-only replica and cache only allowed credentials for branch scenarios. They reduce some credential exposure but do not remove the need to secure Tier-0 administration and replication.
- Why this matters defensively: access to directory replication is equivalent to reading domain secrets (`DCSync`), so replication rights and RPC connectivity to DCs are Tier-0 assets. Replication latency also affects how quickly password resets (such as `krbtgt`) and group changes converge across all DCs.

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

### Directory Attributes That Drive Authentication

Protocols do not decide access from a username alone; they consult directory state:

- **Account and key state:** `sAMAccountName`/`UPN`, enabled/disabled flags, password/key material, and `msDS-SupportedEncryptionTypes` determine whether Kerberos or NTLM authentication succeeds and which encryption types the KDC may issue.
- **Kerberos behavior flags:** `userAccountControl` bits such as `DONT_REQ_PREAUTH` (AS-REP roasting exposure), smartcard-required, or account-not-delegatable alter protocol flows. `servicePrincipalName` binds a service instance to an account whose long-term key encrypts service tickets.
- **Delegation and credentials:** `msDS-AllowedToDelegateTo`, `TRUSTED_FOR_DELEGATION`, and `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD) govern impersonation. `msDS-KeyCredentialLink` supports Windows Hello/PKINIT keys, and `altSecurityIdentities` can map certificates to accounts.
- **Authorization data:** Object ACLs, group memberships, and GPO links decide what an authenticated token can read, change, or execute. LDAP and SMB enforce these ACLs at the resource, while the KDC issues tickets for any SPN without checking whether the caller may actually *use* the target service.

This is why a single attribute change—an added SPN, a modified ACL, a new delegation entry—can completely alter the security impact of an otherwise valid domain account.

---

## Security Boundaries & Defensive Telemetry

The **forest** is the primary AD DS security boundary: compromise of a domain's Tier-0 control—or abuse of parent/child trust keys, Enterprise Admins, Schema Admins, or forest-wide configuration—can affect every domain in the forest. A **domain** is an administrative and replication boundary, not a hard security boundary against a determined attacker who can escalate within the forest. **OUs** are delegation containers; delegating rights on an OU is useful only when the delegated permissions are tightly scoped and audited. External/forest trusts add reachability and must be evaluated with trust direction, transitivity, SID filtering, and selective authentication in mind.

High-value defensive practices and telemetry include:

- **Tiered administration and PAWs** so Tier-0 credentials are never used on user workstations; restrict who can log on to DCs and who holds replication, schema, and domain-admin rights.
- **Directory auditing and forwarding:** logon events (`4624`/`4625`), Kerberos events (`4768` AS-REQ/TGT issuance, `4769` service tickets, `4771` pre-authentication failures), NTLM validation (`4776`), replication-right use (`4662` with replication GUIDs), directory changes (`5136`/`5137`), account/group changes (`4720`, `4728`, `4732`, `4756`), and share access (`5140`/`5145`). Event availability depends on audit policy and Windows version; baseline normal admin activity and correlate rather than alerting on single events in isolation.
- **Reduce legacy exposure:** disable unnecessary LLMNR/NBT-NS/mDNS and NTLM where feasible, require LDAP/SMB signing and channel binding, protect privileged accounts (Protected Users, Credential Guard where applicable), and audit SPNs, delegation, AD CS templates, and ACLs regularly.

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
