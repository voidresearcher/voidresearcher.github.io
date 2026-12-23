---
title: "Active Directory Architecture, Protocols & Enumeration"
description: "Foundational Active Directory knowledge base: forests, domains, trusts, OUs, GPOs, LDAP, Kerberos, NTLM, users/groups, ACLs, password policies, and modern credentialed/uncredentialed enumeration."
chapter: 9
phase: "Active Directory"
difficulty: "intermediate"
order: 9
tags: ["active-directory", "ldap", "kerberos", "ntlm", "bloodhound", "gpo", "acls", "enumeration"]
relatedLinks:
  - label: "Active Directory Under the Hood (Full Deep Dive)"
    href: "/blog/active-directory-domain-authentication/"
  - label: "Active Directory Introduction"
    href: "/blog/active-directory-introduction/"
---

## Mental Model

Active Directory Domain Services (AD DS) is a **centralized identity database (LDAP)** paired with a **ticket/hash authentication authority (Kerberos & NTLM)**, a **configuration engine (GPOs)**, and a **permission graph (ACLs/ACEs)**. Because every enterprise object connects through permissions and group memberships, **AD compromise is almost always a graph-traversal problem**.

```text
Forest (Root Boundary)
 ├── Domain A (corp.local) ──[ Two-Way Trust ]──> Domain B (dev.corp.local)
 │    ├── OU: Domain Controllers (DC01$, NTDS.dit, KDC)
 │    ├── OU: Servers (File, SQL, AD CS)
 │    └── OU: Workstations (Users, Groups, Local Admins)
 └── External / Cross-Forest Trust ──> Partner Forest
```

---

## 1. Core Building Blocks & Security Boundaries

| Concept | Role | Security Significance |
|---|---|---|
| **Domain** | Logical directory unit sharing database (`NTDS.dit`) | Administrative unit (not a hard security boundary inside a forest!) |
| **Forest** | Collection of domains sharing a Schema & Global Catalog | **True Microsoft security boundary** |
| **Domain Controller (DC)** | Hosts AD DS, KDC, DNS, LDAP, SYSVOL | Tier-0 crown jewel; compromise = full domain compromise |
| **OU (Organizational Unit)** | Container for users, computers, and nested containers | Targets for GPO linking & delegated helpdesk rights |
| **GPO (Group Policy Object)** | Centralized configuration pushed to OUs (Computer/User) | Writable GPOs = instant code execution on all linked hosts |
| **User & Computer Accounts** | Identities with SIDs (`S-1-5-21-...-RID`), hashes, and SPNs | Computer accounts (`WS01$`) are valid domain identities! |
| **Groups** | Role collections granting privileges & ACLs | Nested memberships frequently expose unintended admin paths |
| **ACL / ACE** | Discretionary Access Control Lists on AD objects | `GenericAll`, `WriteDacl`, `WriteOwner`, `ForceChangePassword` enable escalation |

---

## 2. Core AD Protocols & Ports

| Port | Protocol | Purpose |
|---|---|---|
| `53` TCP/UDP | **DNS** | Locate DCs via SRV records (`_kerberos._tcp`, `_ldap._tcp`) |
| `88` TCP/UDP | **Kerberos** | Primary ticket-based authentication (TGT / TGS / PAC) |
| `135` TCP | **MSRPC** | Endpoint Mapper (RPC service discovery) |
| `389` / `636` | **LDAP / LDAPS** | Query & modify directory objects (`sAMAccountName`, `memberOf`, SPNs, ACLs) |
| `3268` / `3269` | **Global Catalog** | Forest-wide partial attribute queries |
| `445` TCP | **SMB** | `SYSVOL`/`NETLOGON`, GPO retrieval, remote admin |
| `5985` / `5986` | **WinRM** | PowerShell Remoting |

> For the complete message-by-message breakdown of **Kerberos (`AS-REQ/REP`, `TGS-REQ/REP`, `AP-REQ`, `PAC`)** and **NTLM challenge-response**, read [Active Directory Under the Hood](/blog/active-directory-domain-authentication/).

---

## 3. Uncredentialed Enumeration (Zero Credentials)

Before spraying or guessing, extract usernames, password policies, and open misconfigurations:

```bash
# 1. Domain discovery & SMB signing check
nxc smb <DC_IP>

# 2. Check anonymous/guest SMB & LDAP binds
nxc smb <DC_IP> -u '' -p '' --shares --users --pass-pol
nxc ldap <DC_IP> -u '' -p '' --users

# 3. Validate username list via Kerberos (fast, does NOT lock out accounts!)
kerbrute userenum --dc <DC_IP> -d corp.local users.txt

# 4. Check for accounts without Kerberos pre-authentication (AS-REP Roasting)
impacket-GetNPUsers corp.local/ -dc-ip <DC_IP> -usersfile users.txt -format hashcat
```

---

## 4. Credentialed Enumeration (Linux & Windows)

Once you hold **any** valid domain user credential (even low-privilege), immediately map the entire domain graph.

### From Linux

```bash
# Password policy (MUST check before any spraying!)
nxc smb <DC_IP> -u '<USER>' -p '<PASS>' --pass-pol

# Enumerate users, groups, shares, descriptions (often contain passwords!)
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' --users
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' --groups
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' --trusted-for-delegation
nxc smb <DC_IP> -u '<USER>' -p '<PASS>' --shares

# Collect full attack graph for BloodHound
bloodhound-python -d corp.local -u '<USER>' -p '<PASS>' -ns <DC_IP> -c All --zip
```

### From Windows (PowerView / SharpHound)

```powershell
# BloodHound collection (SharpHound)
.\SharpHound.exe -c All --domain corp.local --zipfilename bh.zip

# PowerView targeted queries
Get-DomainUser -SPN | Select-Object samaccountname, serviceprincipalname
Get-DomainUser -PreauthNotRequired | Select-Object samaccountname
Get-DomainComputer -Unconstrained | Select-Object dnshostname
Get-DomainTrust
Get-DomainGPO -Properties displayname, gpcfilesyspath
```

---

## 5. Reading ACLs & Attack Paths in BloodHound

High-priority BloodHound edges to filter first:

| Edge / Right | What It Lets You Do |
|---|---|
| **`GenericAll` / `FullControl`** | Reset password, add to group, add SPN (targeted Kerberoast), write script |
| **`GenericWrite`** | Modify user/computer attributes (set SPN or Shadow Credentials `msDS-KeyCredentialLink`) |
| **`WriteDacl`** | Grant yourself `GenericAll` or `DCSync` rights on the target object |
| **`WriteOwner`** | Take ownership of the object, then grant yourself `WriteDacl` -> `GenericAll` |
| **`ForceChangePassword`** | Reset a target user's password without knowing their current password |
| **`AddMember` / `AddSelf`** | Add your controlled principal directly to a privileged group |
| **`GetChanges` + `GetChangesAll`** | Perform **DCSync** (replicate password hashes from the DC!) |

---

## 6. Essential AD Arsenal Quick Reference

| Tool | Primary Purpose | Platform |
|---|---|---|
| **NetExec (`nxc`)** | SMB/LDAP/WinRM/MSSQL enum, spraying, shares, GPO/LAPS checks | Linux |
| **BloodHound / SharpHound** | Attack-path graph visualization (ACLs, sessions, trusts, GPOs) | Both |
| **Impacket** | `GetUserSPNs`, `GetNPUsers`, `secretsdump`, `ntlmrelayx`, `psexec`/`wmiexec` | Linux |
| **Rubeus** | Kerberos tickets, Kerberoasting, AS-REP, delegation, S4U | Windows |
| **bloodyAD** | Fast ACL/attribute/password manipulation from Linux | Linux |
| **Certipy** | AD CS certificate template enumeration & ESC1–ESC8 abuse | Linux |
| **Responder / Inveigh** | LLMNR / NBT-NS / mDNS poisoning & Net-NTLMv2 capture | Linux / Win |

---

## Next Step

Now that you can read AD architecture and map attack paths, proceed to **Chapter 10: Active Directory Attacks: Poisoning, ACLs, Trusts & DCSync**.
