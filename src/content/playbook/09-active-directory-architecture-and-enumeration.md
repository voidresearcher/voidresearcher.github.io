---
title: "Active Directory Architecture, Protocols & Enumeration"
description: "First-principles Active Directory knowledge base: partitions, trusts, FSMO roles, GPOs, LDAP/Kerberos/NTLM/SMB port map, complete uncredentialed & credentialed enumeration syntax (nxc, kerbrute, BloodHound, SharpHound, PowerView, ldapsearch), ACL edge reference, and authoritative citations."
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

Active Directory Domain Services (AD DS) combines a **replicated hierarchical database (`NTDS.dit`, queried via LDAP)**, an **authentication authority (Kerberos & NTLM)**, a **centralized policy engine (GPOs over SMB/LDAP)**, and a **permission graph (DACLs/ACEs)**. Because identities, groups, sessions, computers, and ACLs interconnect as a directed graph, **Active Directory compromise is fundamentally a graph-traversal problem**.

```text
Forest (True Microsoft Security Boundary)
 ├── Domain A (corp.local) ──[ Two-Way Transitive Trust ]──> Domain B (dev.corp.local)
 │    ├── OU: Domain Controllers (DC01$, NTDS.dit, KDC, DNS)
 │    ├── OU: Servers (File, SQL, AD CS)
 │    └── OU: Workstations (Users, Groups, Local Admins)
 └── External / Cross-Forest Trust ──> Partner Forest (SID Filtering usually enabled)
```

---

## 1. Core Building Blocks & Security Boundaries

| Component | Internal Role | Security Significance |
|---|---|---|
| **Domain** | Logical directory unit (`DC=corp,DC=local`) sharing `NTDS.dit` | **Administrative boundary** — not a hard security boundary inside a forest |
| **Forest** | Collection of domains sharing Schema & Configuration partitions | **True Microsoft security boundary** |
| **Domain Controller (DC)** | Hosts AD DS, KDC, DNS, LDAP, `SYSVOL` | Tier-0 crown jewel; DC compromise = full domain compromise |
| **OU (Organizational Unit)** | Container for users, computers, and nested OUs | Used for delegated helpdesk permissions & GPO linking |
| **GPO (Group Policy Object)** | Centralized config stored in `SYSVOL` + AD `groupPolicyContainer` | Writable GPOs give immediate code execution on all linked hosts |
| **Security Principals** | Users, computers (`WS01$`), groups, gMSAs with SIDs (`S-1-5-21-...-RID`) | Computer accounts are valid authenticated domain users! |
| **ACL / ACE** | Discretionary Access Control Lists attached to AD objects | `GenericAll`, `WriteDacl`, `WriteOwner`, `ForceChangePassword` enable escalation |

---

## 2. AD Protocol & Port Map

| Port | Protocol | Purpose |
|---|---|---|
| **`53` TCP/UDP** | **DNS** | Locate DCs & services via `SRV` records (`_kerberos._tcp`, `_ldap._tcp.dc._msdcs`) |
| **`88` TCP/UDP** | **Kerberos** | Primary ticket-based authentication (`AS-REQ/REP`, `TGS-REQ/REP`, `PAC`) |
| **`135` TCP** | **MSRPC** | Endpoint Mapper (dynamic RPC service discovery) |
| **`389` / `636`** | **LDAP / LDAPS** | Query & modify directory objects (`sAMAccountName`, `memberOf`, SPNs, DACLs) |
| **`3268` / `3269`** | **Global Catalog** | Forest-wide partial attribute queries |
| **`445` TCP** | **SMB** | `SYSVOL`/`NETLOGON`, GPO retrieval, named pipes, remote administration |
| **`5985` / `5986`** | **WinRM** | WS-Management PowerShell Remoting |

> For the complete message-by-message protocol breakdown (`AS-REQ/REP`, `TGS-REQ/REP`, `AP-REQ`, `PAC`, and NTLM challenge-response), read [Active Directory Under the Hood](/blog/active-directory-domain-authentication/).

---

## 3. Uncredentialed Enumeration (Zero Credentials)

Before running any password spray, extract signing status, password policies, anonymous binds, and valid usernames without locking accounts:

```bash
# 1. Domain discovery, OS build, hostname & SMB signing check
nxc smb <DC_IP>

# 2. Anonymous & Guest SMB/LDAP bind checks
nxc smb <DC_IP> -u '' -p '' --shares --users --pass-pol
nxc smb <DC_IP> -u 'guest' -p '' --shares --rid-brute 5000
nxc ldap <DC_IP> -u '' -p '' --users
ldapsearch -x -H ldap://<DC_IP> -b "DC=corp,DC=local" "(objectClass=user)" sAMAccountName

# 3. Validate username list via Kerberos (fast, does NOT trigger failed-logon lockouts!)
kerbrute userenum --dc <DC_IP> -d corp.local /usr/share/seclists/Usernames/xato-net-10-million-usernames.txt

# 4. Unauthenticated AS-REP Roasting check (accounts with DONT_REQ_PREAUTH)
impacket-GetNPUsers corp.local/ -dc-ip <DC_IP> -usersfile valid_users.txt -format hashcat -outputfile asrep.hashes
```

---

## 4. Credentialed Enumeration (Linux & Windows)

Once you hold **any** valid domain credential (even a low-privileged user or computer account `$`), map the entire domain attack graph:

### From Linux (`NetExec`, `bloodhound-python`, `ldapdomaindump`)

```bash
# Password & lockout policy (ALWAYS check BEFORE spraying!)
nxc smb <DC_IP> -u '<USER>' -p '<PASS>' --pass-pol

# Users, descriptions (often contain plaintext passwords!), groups, computers, delegation
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' --users
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' --groups
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' --trusted-for-delegation
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' --gmsa
nxc smb <DC_IP> -u '<USER>' -p '<PASS>' --shares

# Collect complete BloodHound attack graph (requires DNS pointing to DC via -ns)
bloodhound-python -d corp.local -u '<USER>' -p '<PASS>' -ns <DC_IP> -c All --zip

# Generate HTML/JSON AD snapshot with ldapdomaindump
ldapdomaindump -u 'CORP\<USER>' -p '<PASS>' <DC_IP> -o ./ldd_out
```

### From Windows (`SharpHound`, `PowerView`, native `nltest`/`ActiveDirectory`)

```powershell
# BloodHound collection (SharpHound)
.\SharpHound.exe -c All --domain corp.local --zipfilename bh.zip

# PowerView targeted queries
Get-DomainUser -SPN | Select-Object samaccountname, serviceprincipalname, memberof
Get-DomainUser -PreauthNotRequired | Select-Object samaccountname
Get-DomainComputer -Unconstrained | Select-Object dnshostname
Get-DomainTrust
Get-DomainGPO -Properties displayname, gpcfilesyspath

# Built-in Windows queries (zero offensive tools needed)
nltest /domain_trusts /all_trusts
net group "Domain Admins" /domain
net accounts /domain
```

---

## 5. High-Priority BloodHound ACL Edges

| Edge / Right | Abuse Capability |
|---|---|
| **`GenericAll` / `FullControl`** | Full rights: reset password, add to group, add SPN, write Shadow Credentials |
| **`GenericWrite`** | Modify attributes: targeted Kerberoast (`servicePrincipalName`) or Shadow Credentials (`msDS-KeyCredentialLink`) |
| **`WriteDacl`** | Edit object DACL to grant yourself `GenericAll` or `DCSync` rights |
| **`WriteOwner`** | Change owner to yourself, then grant `WriteDacl` → `GenericAll` |
| **`ForceChangePassword`** | Reset a user's password without knowing the old password |
| **`AddMember` / `AddSelf`** | Add controlled principal directly into a privileged group |
| **`GetChanges` + `GetChangesAll`** | Perform **`DCSync`** (replicate all password hashes from the DC) |

---

## 6. Essential AD Arsenal Quick Reference

| Tool | Primary Purpose | Platform |
|---|---|---|
| **NetExec (`nxc`)** | SMB/LDAP/WinRM/MSSQL enum, spraying, shares, GPO/LAPS/ADCS | Linux |
| **BloodHound / SharpHound** | Attack-path graph visualization (ACLs, sessions, trusts, GPOs) | Both |
| **Impacket** | `GetUserSPNs`, `GetNPUsers`, `secretsdump`, `ntlmrelayx`, `getST`, `addcomputer` | Linux |
| **Rubeus** | Kerberos tickets, roasting, delegation, `S4U`, `PTT`, `monitor` | Windows |
| **bloodyAD** | Fast ACL, group, password, and attribute manipulation | Linux |
| **Certipy (`certipy-ad`)** | AD CS certificate template enumeration & ESC1–ESC13 abuse | Linux |
| **Responder / Inveigh** | LLMNR / NBT-NS / mDNS poisoning & Net-NTLMv2 capture | Linux / Win |

---

## 7. Detection & Defensive Controls

- **LDAP Reconnaissance Telemetry**: Enable **Directory Service Event ID `1644`** (with adjusted `Expensive Search Results Threshold` / `Inefficient Search Results Threshold`) or monitor LDAP traffic via Defender for Identity / ETW (`Microsoft-Windows-LDAP-Client`) for bulk queries filtering `servicePrincipalName=*`, `userAccountControl`, or `nTSecurityDescriptor`.
- **BloodHound / SharpHound Collection**: Alert on rapid sequential **SAMR (`MS-SAMR`) / SRVSVC (`NetSessionEnum`) / SMB `445`** fan-out from a single non-admin workstation across many hosts, and **Event ID `4662`** bursts.
- **Anonymous & Legacy Restrictions**: Enforce `RestrictAnonymous` = 2, require **LDAP signing + channel binding (EPA)**, disable NetBIOS/LLMNR where unused, and store service passwords in **gMSAs** rather than LDAP `description` fields.
- **Privileged Group Hygiene**: Continuously audit Tier-0 ACLs (`GenericAll`, `WriteDacl`, `WriteOwner`, `DCSync`) using automated graph review (BloodHound / PingCastle).

---

## References

- Microsoft Learn — [Active Directory Domain Services Overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview)
- BloodHound Documentation — [BloodHound Community Edition Docs](https://bloodhound.specterops.io/)
- MITRE ATT&CK — [T1087.002: Domain Account Discovery](https://attack.mitre.org/techniques/T1087/002/) & [T1069.002: Domain Groups](https://attack.mitre.org/techniques/T1069/002/)
