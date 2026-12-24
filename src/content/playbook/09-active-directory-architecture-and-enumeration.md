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

# 3. Validate username list via Kerberos AS-REQ (does not normally
# increment account badPwdCount/lockouts, but still generates Kerberos
# error/DC telemetry and can reveal valid accounts)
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

## 7. Mechanics, Limits & Operational Telemetry

### Directory Data and Protocols
AD DS stores objects in `NTDS.dit` and exposes them through LDAP, while DNS locates services and domain controllers. LDAP clients first bind: **simple bind** sends credentials and should only be used over LDAPS or with signing/channel binding protections; **SASL/GSSAPI (Kerberos)** binds without sending a password. Anonymous bind behavior depends on DC policy and is disabled by default in modern configurations. LDAP queries can be paged (`LDAP_CONTROL_PAGEDRESULTS`), filtered by attributes/object classes, and scoped to naming contexts; Global Catalog queries (`3268/3269`) are partial-attribute searches across domains, which is why BloodHound/SharpHound may query GC for cross-domain trust and membership data.

LDAP administrative rights are governed by ACLs on directory objects, not filesystem permissions; auditing requires Directory Service Access auditing and diagnostic logging (Event `1644` is tied to expensive/inefficient search diagnostics, not a complete LDAP access log). Because LDAP traffic can be encrypted (LDAPS/StartTLS) or signed, network-only detection is limited without endpoint/DC telemetry. LDAP signing protects integrity of LDAP bind/operations, while channel binding (EPA) binds authentication to the TLS channel and is crucial against relay.

### Replication, FSMO, GPO, and Trusts
- **Replication:** Multi-master replication propagates changes between DCs; each object has metadata (`repsFrom`, USNs, invocation IDs) used for conflict resolution. DCSync abuses the replication protocol (`DRSUAPI`) by presenting as a DC; the required rights (`DS-Replication-Get-Changes`, `...-All`) are high-value ACL edges. Directory Service Access auditing records replication access (`4662`) with GUIDs, though the event must be interpreted with the extended-rights GUIDs and the account context.
- **FSMO roles:** Schema Master and Domain Naming Master are forest-wide; PDC Emulator, RID Master, and Infrastructure Master are domain-wide. Losing a role holder affects specific operations (schema changes, domain add/remove, time/password/lockout behavior, RID allocation, cross-domain references). FSMO role holders are Tier-0 assets; compromise of a DC hosting roles is equivalent to domain/forest compromise.
- **GPOs:** Group Policy objects are stored in AD (`groupPolicyContainer`) with files in `SYSVOL` replicated via DFS-R; clients read GPOs over SMB/LDAP. Write access to a linked GPO or `SYSVOL` policy files can yield code execution across linked OUs/computers; `SYSVOL` can also contain legacy credentials (`Groups.xml` cpassword) and scripts. GPO processing is subject to security filtering, WMI filters, and link order — a writable GPO is only impactful if linked/applied and the attacker can modify relevant settings/files.
- **Trusts:** Intra-forest trusts are transitive within the forest; external/cross-forest trusts are non-transitive by default and may enforce SID filtering (`Quarantine`). SID filtering blocks SIDs from the other forest in authorization data (except allowed well-known SIDs), which limits naive ExtraSids attacks across an external trust; it may not be enabled or may allow specific SIDs depending on configuration. Trust direction/transitivity and selective authentication affect what cross-trust access is possible.

### BloodHound/Enumeration Data Semantics
SharpHound/BloodHound collect object properties, group memberships, ACLs, sessions, trusts, GPO links, and local admin/remote access rights. The graph is a **snapshot** with collection-method caveats:

- **ACL edges** reflect effective rights derived from ACEs; inherited ACEs and object-specific rights matter. A single `GenericAll` edge is straightforward, but some paths depend on rights like `WriteOwner` + `WriteDacl` or extended rights.
- **Session data** depends on collection method (`NetSessionEnum`, registry, C$ checks, etc.), requires privileges on target hosts, and is timing-sensitive. Missing session data does not mean no sessions; false/aged data can suggest paths that no longer exist.
- **Local admin rights** and GPO edges depend on collection scope and can be stale after changes. Always verify a high-value edge with a targeted check before exploiting.
- **Collection noise:** SharpHound/BloodHound commonly produce broad LDAP, SMB, and RPC fan-out; modern EDR/NDR and DC logging can detect it, and some enforcement tools throttle or block enumeration.

### Kerberos Username Enumeration and Spray Limits
Kerberos AS-REQ username enumeration distinguishes "client not found" from "pre-authentication required" errors and generally does not increment bad-password counters, but it still creates DC Kerberos traffic and may be logged; overly rapid enumeration can look like scanning. Password spraying must account for domain and fine-grained password/lockout policies, existing bad-password counts, and the observation window; "1–2 passwords across users then wait" is a safety heuristic, not a guarantee against lockouts if prior failures exist. Kerberos pre-authentication failures and NTLM failures can produce different event patterns; monitor both.

### Defensive Telemetry and Limits
Useful controls include disabling LLMNR/NBT-NS/mDNS where unused, requiring LDAP signing + channel binding, restricting anonymous binds, tiering admin access, protecting Tier-0 accounts with Protected Users/smart cards, monitoring replication rights changes and `4662`, auditing GPO changes, and restricting who can write `SYSVOL`/GPOs. Event IDs alone are noisy: `1644` requires diagnostic thresholds; `4662` requires correct audit policy and GUID mapping; network LDAP telemetry may be encrypted. Combine DC logs with endpoint process/authentication telemetry and identity-protection tools, and baseline legitimate admin/helpdesk activity to reduce false positives.

---

## 8. Detection & Defensive Controls

- **LDAP Reconnaissance Telemetry**: Enable **Directory Service Event ID `1644`** (with adjusted `Expensive Search Results Threshold` / `Inefficient Search Results Threshold`) or monitor LDAP traffic via Defender for Identity / ETW (`Microsoft-Windows-LDAP-Client`) for bulk queries filtering `servicePrincipalName=*`, `userAccountControl`, or `nTSecurityDescriptor`.
- **BloodHound / SharpHound Collection**: Alert on rapid sequential **SAMR (`MS-SAMR`) / SRVSVC (`NetSessionEnum`) / SMB `445`** fan-out from a single non-admin workstation across many hosts, and **Event ID `4662`** bursts.
- **Anonymous & Legacy Restrictions**: Enforce `RestrictAnonymous` = 2, require **LDAP signing + channel binding (EPA)**, disable NetBIOS/LLMNR where unused, and store service passwords in **gMSAs** rather than LDAP `description` fields.
- **Privileged Group Hygiene**: Continuously audit Tier-0 ACLs (`GenericAll`, `WriteDacl`, `WriteOwner`, `DCSync`) using automated graph review (BloodHound / PingCastle).

---

## 9. Active Directory Architecture Deep Dive

### Logical and Physical Structure

| Component | Purpose / Security Boundary | Enumeration / Abuse Relevance |
|---|---|---|
| **Forest** | Top-level security boundary; shares schema, configuration, global catalog, and trust relationships | Forest Admin/Tier-0 compromise is catastrophic; forest trusts and schema changes matter |
| **Domain** | Authentication/authorization boundary; owns an `NTDS.dit` database and domain SID | Domain Admin = full domain control; child domains trust parent by default |
| **Tree** | Namespace of domains sharing a contiguous DNS name (e.g., `corp.local`, `emea.corp.local`) | Parent-child trust is transitive, two-way by default unless filtered |
| **Organizational Unit (OU)** | Container for delegation of administration and GPO linking | OU ACLs/GPO links can grant attack paths; not a security boundary |
| **Site / Subnet** | AD physical topology for replication and client DC selection | Site/subnet info maps network layout; sites not automatically security zones |
| **Domain Controller (DC)** | Holds domain partition, authenticates Kerberos/NTLM, replicates directory | Tier-0 asset; DC compromise = domain compromise |
| **Global Catalog (GC)** | Partial replica of all domains in forest; ports 3268/3269 | Forest-wide search; exposes accounts/groups across domains |
| **RODC** | Read-only DC for remote sites; filtered attribute set, cached credentials | Limited credential exposure; can be abused for credential relay/password caching if misconfigured |
| **FSMO roles** | Schema Master, Domain Naming Master (forest); PDC Emulator, RID Master, Infrastructure Master (domain) | Identify PDC for time/password attacks, RID for SID history/forgery, Schema for schema modifications |
| **Naming contexts/partitions** | Domain, Configuration, Schema, Application (e.g., DomainDnsZones) | LDAP searches target specific partitions; sensitive config/schema data lives outside domain partition |
| **Schema** | Object/attribute definitions and OIDs | Schema Admin is forest-level power; adding attributes can be persistence |
| **SYSVOL / DFS-R** | Replicated policies/scripts/GPP XML | Legacy `cpassword` GPP, logon scripts, writable GPO files; SMB share exposure |
| **Trusts** | Authentication path between domains/forests/realms | Direction/transitivity, SID filtering, selective authentication determine cross-domain attacks |

### Directory Partitions, LDAP DN and Attributes

LDAP distinguishes object classes and attributes. A user DN might be `CN=Alice,OU=Employees,DC=corp,DC=local`. Important security attributes:

| Attribute / Property | Meaning | Attack / Defense Value |
|---|---|---|
| `userAccountControl` | Bitfield of account flags | `DONT_REQ_PREAUTH` (0x400000) = AS-REP roastable; `TRUSTED_FOR_DELEGATION` (0x80000) = unconstrained; `TRUSTED_TO_AUTH_FOR_DELEGATION` (0x1000000) = protocol transition; `PASSWD_NOTREQD` (0x20), `DONT_EXPIRE_PASSWORD` (0x10000), `ACCOUNTDISABLE` (0x2), `SMARTCARD_REQUIRED` (0x40000) |
| `servicePrincipalName` | SPNs registered to account | Kerberoastable user/service accounts; duplicate SPNs can indicate misconfiguration/hijack |
| `msDS-AllowedToDelegateTo` | Constrained delegation target SPNs | KCD abuse; `TRUSTED_TO_AUTH_FOR_DELEGATION` enables protocol transition |
| `msDS-AllowedToActOnBehalfOfOtherIdentity` | Security descriptor for RBCD | Write access to this attribute on a computer = RBCD takeover |
| `msDS-KeyCredentialLink` | Windows Hello/certificate key credentials | Shadow Credentials persistence/privilege escalation |
| `msDS-ManagedPassword` | gMSA managed password blob (constructed) | Readable by authorized principals (`msDS-GroupMSAMembership`) |
| `ms-Mcs-AdmPwd` / `msLAPS-*` | Legacy LAPS / Windows LAPS password attributes | Delegated readers get local admin password; audit read permissions |
| `sIDHistory` | Previous SIDs from migrated accounts/domains | SID-history abuse/persistence, especially across trusts |
| `adminCount` | Protected admin account marker | `adminCount=1` often indicates inherited AdminSDHolder protections/privileged history |
| `memberOf` / `primaryGroupID` | Group membership | Nested group expansion; primary group is not always listed in `memberOf` |
| `pwdLastSet`, `lastLogonTimestamp`, `lockoutTime`, `badPwdCount`, `logonCount` | Account activity/lockout | Spray safety, stale/dormant accounts, password age |
| `msDS-SupportedEncryptionTypes` | Kerberos encryption types | RC4 vs AES; RC4-only enables faster Kerberoast cracking |
| `trustAttributes`, `trustDirection`, `trustPartner`, `trustAuthIncoming/Outgoing`, `securityIdentifier` | Trust configuration/keys | Cross-domain/forest trust attacks; SID filtering/selective auth |
| `pKICertificateTemplate`, `msPKI-*`, `pKIEnrollmentService` | AD CS templates/CA config | ESC misconfigurations, certificate enrollment abuse |
| `objectSid`, `objectGUID` | Unique identity | SID-to-name resolution, ACL analysis, Golden/Silver ticket crafting |

**`userAccountControl` LDAP filters** use the bitwise matching rule `1.2.840.113556.1.4.803` (LDAP_MATCHING_RULE_BIT_AND). Example: AS-REP roastable accounts: `(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))` (0x400000 = 4,194,304). Unconstrained delegation: `(userAccountControl:1.2.840.113556.1.4.803:=524288)`.

---

## 10. Comprehensive AD Enumeration Workflow & LDAP Queries

### DNS, DC, Site and Trust Discovery

```bash
# DNS SRV records and DC locator
dig SRV _ldap._tcp.dc._msdcs.corp.local @<DC_IP>
dig SRV _kerberos._tcp.dc._msdcs.corp.local @<DC_IP>
dig SRV _ldap._tcp.corp.local @<DC_IP>
nltest /dsgetdc:corp.local /force
nltest /dclist:corp.local
nltest /domain_trusts /all_trusts /v
nltest /sc_query:corp.local
```

```powershell
Import-Module ActiveDirectory
Get-ADDomain | Select-Object Name,DNSRoot,NetBIOSName,DomainSID,PDCEmulator,RIDMaster,InfrastructureMaster
Get-ADForest | Select-Object Name,RootDomain,Domains,GlobalCatalogs,SchemaMaster,DomainNamingMaster
Get-ADDomainController -Filter * | Select-Object Name,HostName,IPv4Address,Site,IsGlobalCatalog,IsReadOnly,OperatingSystem
Get-ADTrust -Filter * -Properties * | Select-Object Name,Direction,ForestTransitive,SIDFilteringQuarantined,SelectiveAuthentication,TargetName
netdom query fsmo
gpresult /r /scope:computer
```

```bash
# Sites/subnets via LDAP (authenticated)
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "CN=Sites,CN=Configuration,DC=corp,DC=local" "(objectClass=site)" name description
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "CN=Sites,CN=Configuration,DC=corp,DC=local" "(objectClass=subnet)" name siteObject
```

### LDAP Search Cookbook (Users, Groups, Computers, OUs, GPOs, ACLs)

```bash
# Common LDAP searches (use paged results -E pr=1000/noprompt for large directories)
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' -E pr=1000/noprompt \
  -b "DC=corp,DC=local" "(objectClass=user)" sAMAccountName userPrincipalName displayName description mail memberOf pwdLastSet lastLogonTimestamp userAccountControl servicePrincipalName

# AS-REP roastable accounts (DONT_REQ_PREAUTH = 0x400000)
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' -E pr=1000/noprompt \
  -b "DC=corp,DC=local" "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" sAMAccountName pwdLastSet

# Kerberoastable accounts (SPN set, not krbtgt, enabled)
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' -E pr=1000/noprompt \
  -b "DC=corp,DC=local" "(&(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))" sAMAccountName servicePrincipalName msDS-SupportedEncryptionTypes

# Unconstrained delegation (TRUSTED_FOR_DELEGATION = 0x80000 = 524288)
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(userAccountControl:1.2.840.113556.1.4.803:=524288)" sAMAccountName servicePrincipalName

# Constrained delegation, RBCD, protected admin accounts
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(msDS-AllowedToDelegateTo=*)" sAMAccountName msDS-AllowedToDelegateTo
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)" sAMAccountName
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(adminCount=1)" sAMAccountName memberOf

# LAPS / gMSA / trusts / GPO / ADCS objects
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(&(objectClass=computer)(ms-Mcs-AdmPwd=*))" cn ms-Mcs-AdmPwd
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(objectClass=msDS-GroupManagedServiceAccount)" sAMAccountName msDS-GroupMSAMembership
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(objectClass=trustedDomain)" name trustDirection trustAttributes
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(objectClass=groupPolicyContainer)" displayName gPCFileSysPath
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "DC=corp,DC=local" "(objectClass=pKICertificateTemplate)" name msPKI-Certificate-Name-Flag msPKI-Enrollment-Flag pKIExtendedKeyUsage
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' \
  -b "CN=Configuration,DC=corp,DC=local" "(objectClass=pKIEnrollmentService)" cn dNSHostName certificateTemplates
```

**ACL enumeration via LDAP/AD:** standard `ldapsearch` does not decode `nTSecurityDescriptor` nicely; use `ldapdomaindump` (JSON/HTML ACLs), `bloodyAD get object --attr nTSecurityDescriptor`? Better use `bloodhound`/`PowerView` and `ADACLScanner`. On Windows:
```powershell
Get-ADUser -Filter * -Properties nTSecurityDescriptor | Select-Object sAMAccountName,@{n='ACL';e={$_.nTSecurityDescriptor.Access}} | Format-List
```

### Credentialed Linux Enumeration Tools

```bash
# NetExec: users, groups, computers, delegation, spraying/roast, signing
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --users
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --groups
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --computers
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --admin-count
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --trusted-for-delegation
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --asreproast asrep.txt
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --kerberoasting kerb.txt
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local -M adcs
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local -M maq
nxc ldap <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local -M laps
nxc smb <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --pass-pol
nxc smb <DC_IP> -u '<USER>' -p '<PASS>' -d corp.local --sessions
```

```bash
# Domain dump (LDAP) and BloodHound collection
ldapdomaindump -u 'corp.local\user' -p '<PASS>' -o ldapdump <DC_IP>
bloodhound-python -u '<USER>' -p '<PASS>' -d corp.local -ns <DC_IP> -c All --zip
bloodhound-python -u '<USER>' -p '<PASS>' -d corp.local -ns <DC_IP> -c DCOnly -o bh_dconly
windapsearch -d corp.local -u '<USER>' -p '<PASS>' --da
# windapsearch examples: -U users, -G groups, -C computers, --gpos, --unconstrained-users, --unconstrained-computers
adidnsdump -u 'corp.local\user' -p '<PASS>' <DC_IP> -r
enum4linux-ng -A -u '<USER>' -p '<PASS>' <DC_IP>
rpcclient -U 'corp.local\user%<PASS>' <DC_IP> -c "enumdomusers; enumdomgroups; querydominfo; getdompwinfo"
```

### Windows / PowerShell Enumeration (PowerView & SharpHound)

```powershell
# PowerView targeted queries (run in-memory from controlled lab/engagement tooling)
. .\PowerView.ps1
Get-Domain
Get-DomainController
Get-DomainUser -Identity alice -Properties *
Get-DomainUser -SPN
Get-DomainUser -PreauthNotRequired
Get-DomainUser -AdminCount
Get-DomainGroup -Identity "Domain Admins" -Recurse
Get-DomainComputer -Properties Name,OperatingSystem,msDS-AllowedToActOnBehalfOfOtherIdentity
Get-DomainComputer -Unconstrained
Get-DomainTrust
Get-DomainOU
Get-DomainGPO
Get-DomainGPOLocalGroup
Get-DomainGPOUserLocalGroupMapping -Identity alice
Get-DomainObjectAcl -Identity "Domain Admins" -ResolveGUIDs
Get-ObjectAcl -SamAccountName alice -ResolveGUIDs
Find-LocalAdminAccess -Verbose
Find-DomainUserLocation -Stealth
Invoke-UserHunter -Stealth
Get-NetSession -ComputerName <TARGET>
Get-DomainSPNTicket -SPN "MSSQLSvc/sql.corp.local:1433" -OutputFormat Hashcat
ConvertFrom-SID S-1-5-21-...
```

```cmd
:: SharpHound collection (OPSEC: DCOnly is quieter; All gathers sessions/local admin)
SharpHound.exe -c All --zipfilename bloodhound.zip
SharpHound.exe -c DCOnly --zipfilename dconly.zip
:: Session collection (often requires local admin / can be noisy)
SharpHound.exe -c Session --Loop --Loopduration 02:00:00 --Loopinterval 00:05:00 --Throttle 100 --Jitter 20
```

```powershell
# Built-in optional AD module / dsquery / net commands (less noisy, less coverage)
Get-ADObject -LDAPFilter "(objectClass=user)" -SearchBase "DC=corp,DC=local" -Properties sAMAccountName,description
Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwd
Get-ADGroupMember -Identity "Domain Admins" -Recursive
net users /domain
net groups /domain
net group "Domain Admins" /domain
dsquery user -limit 0
dsquery computer -limit 0
dsquery group -limit 0
```

**OPSEC:** BloodHound collection with `All` can generate hundreds/thousands of LDAP queries, session enumeration, and admin checks. Use `DCOnly` for low-noise directory/ACL collection, throttle/jitter sessions, and coordinate with RoE. `SharpHound` may trigger AMSI/ETW/EDR; `BloodHound CE` and collection hygiene should be documented.

---

## 11. AD CS, Trust, GPO, DNS & Delegation Enumeration

### AD CS Enumeration

AD CS is one of the most common paths to domain escalation. Enumerate CAs, templates, enrollment endpoints, ACLs, and CA settings before attempting abuse.

```bash
# Certipy (LDAP/RPC/HTTP discovery). Use -vulnerable for real findings, -stdout for quick view
certipy find -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -vulnerable -stdout
certipy find -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -json -output adcs_find
# Also inspect output JSON/table for ESC categories and enrollment endpoints.
```

```cmd
:: Certify (Windows .NET)
Certify.exe find /vulnerable /currentuser
certutil -config - -ping
certutil -TCAInfo
```

What to check: CA hostname/HTTP enrollment (`/certsrv/`), enabled templates, `msPKI-Certificate-Name-Flag` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`), `msPKI-Enrollment-Flag`, `msPKI-Certificate-Application-Policy`/EKU, template ACLs (Enroll/AutoEnroll/Write), CA ACLs (`ManageCA`, `ManageCertificates`), `EDITF_ATTRIBUTESUBJECTALTNAME2` (ESC6), security extension setting (ESC9/10/14/16), issuance policies (ESC13), and RPC/HTTP enrollment exposure (ESC8/11). Details on ESC1–ESC17 and exploitation are in Chapter 10.

### GPO, Local Group Mapping & SYSVOL

```powershell
Get-GPO -All | Select-Object DisplayName,Id,GpoStatus,ModificationTime
Get-GPOReport -All -ReportType XML -Path C:\Temp\gpos.xml
Get-GPOReport -Name "Default Domain Policy" -ReportType Html -Path C:\Temp\gpo.html
gpresult /r /scope:computer
gpresult /h C:\Temp\gpresult.html
```

- **GPO local group membership** (Restricted Groups / Groups.xml): `Get-DomainGPOLocalGroup` (PowerView) reveals which GPOs add users/groups to local admin/RDP/other groups. `Get-DomainGPOComputerLocalGroupMapping` / `Get-DomainGPOUserLocalGroupMapping` map affected machines/users.
- **SYSVOL readable by authenticated users** (normal): search for `Groups.xml`, `Services.xml`, `ScheduledTasks.xml`, `Registry.xml`, `Scripts`, logon scripts, `cpassword` values. Use `impacket-Get-GPPPassword` (authenticated), `gpp-decrypt`, or manual inspection.
- **Writable GPO/SYSVOL/script** allows GPO abuse or script replacement; check ACLs on GPO objects (`Get-GPO`/`Get-DomainObjectAcl`) and SYSVOL directories.

### DNS, Delegation and Sensitive Objects

```powershell
# DNS records via ADIDNS (requires DNS/LDAP access)
Get-DnsServerResourceRecord -ZoneName corp.local -ComputerName <DC> -RRType A
# Record ACLs may allow unauthenticated/authenticated addition of DNS records → coercion/hijack in misconfigs
```

```bash
# Delegation summaries via LDAP
ldapsearch ... "(&(objectClass=user)(msDS-AllowedToDelegateTo=*))" ...
ldapsearch ... "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)" ...
ldapsearch ... "(userAccountControl:1.2.840.113556.1.4.803:=524288)" ...
# gMSA and LAPS permissions via ACL analysis/BloodHound
# ADIDNS dump
adidnsdump -u 'corp.local\user' -p '<PASS>' <DC_IP> -r
```

**Sensitive groups/objects to enumerate:** Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins, Group Policy Creator Owners, Protected Users, Cert Publishers, RAS and IAS Servers, Exchange Windows Permissions/Exchange Trusted Subsystem (if Exchange), Azure AD Connect service account (`MSOL_*`), SCCM roles, gMSA/LAPS readers, service accounts with SPNs, trusts, RODCs, and accounts with password never expires / no preauth / adminCount=1.

### BloodHound Edge Interpretation & Attack Path Priorities

| Edge / Property | Meaning | Typical Follow-Up |
|---|---|---|
| `MemberOf`, nested groups | Group membership | Expand effective privileges; note primaryGroupID |
| `AdminTo`, `HasSession` | Local admin / logged-on user | Credential/token theft, lateral movement |
| `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, `SQLAdmin` | Remote execution rights | Move to target using corresponding protocol |
| `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `Owns` | Full/write/ACL control | ACL abuse: reset password, add member, grant DCSync, shadow credentials, RBCD |
| `ForceChangePassword`, `AddMember`, `AddSelf` | Specific rights | Direct escalation without needing full control |
| `DCSync`, `GetChanges`, `GetChangesAll` | Replication rights | Dump domain secrets; observe event 4662 |
| `AllowedToDelegate`, `AllowedToAct` | Constrained delegation / RBCD | S4U abuse / RBCD chain to target SPN |
| `AddKeyCredentialLink`, `WriteKeyCredentialLink` | Shadow credential write | `Whisker`/`certipy shadow`/`bloodyAD add shadowCredential` |
| `ReadLAPSPassword`, `ReadGMSAPassword` | Read LAPS/gMSA secrets | Retrieve local admin password or gMSA password hash |
| `WriteSPN`, `WriteAccountRestrictions` | SPN/account restriction control | Kerberoast/new SPN, unconstrained delegation/config changes |
| `GpLink`, `Contains`, `GenericAll` on OU/GPO | GPO/OU control | GPO abuse / link malicious GPO |
| `ADCSESC*` | Certified Pre-Owned path(s) | `certipy req`/`Certify`; see Chapter 10 |

Prioritize **shortest, quietest, most reliable** paths to the engagement objective (Tier-0, sensitive data, production impact) rather than exploiting every edge. Validate BloodHound data freshness and whether properties reflect current ACLs (e.g., `Owns` may not automatically grant write until ACL/ownership abuse is performed). Some edges require interactive graph validation; run targeted checks (`icacls`, `Get-ObjectAcl`) before executing.

---

## 12. AD Enumeration OPSEC & Telemetry

- **LDAP:** 1644 expensive/verbose LDAP search events if configured, DC LDAP query volume, event 4662 for sensitive object access, 5136 for directory modifications (not plain reads). BloodHound/SharpHound query patterns and tool hashes may be flagged by Defender for Identity/EDR.
- **Kerberos:** AS-REQ for user enumeration generates 4768 failures (preauth failures) and may trigger alerts; password sprays generate 4771/4625. Avoid exceeding lockout thresholds (see Chapter 10).
- **SMB/RPC:** enumeration sessions and share access generate 4624 type 3, 5140/5145; `enum4linux`, `nxc`, `rpcclient` patterns may alert; SMB signing prevents relay but not enumeration.
- **LDAP signing/channel binding:** perform only reads; require LDAPS when possible to avoid sending credentials in cleartext over network (though `ldap://` simple bind may still be accepted; credentials on wire are risky and observable).
- **Noise vs coverage:** `DCOnly` + targeted LDAP is much quieter than session/local-admin sweeps; collect session data only when needed and within RoE. Record all collection timestamps and accounts used.
- **Detection/hardening:** enable advanced audit policies for directory service access, logon events, Kerberos, and PowerShell; deploy Defender for Identity; restrict anonymous/guest access; monitor `adminCount=1`, new SPNs, ACL changes, `msDS-KeyCredentialLink` writes, LAPS reads; enforce tiered admin model and least privilege. Use canary accounts/ACL traps to detect ACL enumeration/abuse.

---

## 13. AD Enumeration Lab & Reporting Checklist

1. Build a GOAD/HTB/THM AD lab; from an unauthenticated Linux host, enumerate DNS/SRV, DC hostname, domain name, SMB signing, LDAP anonymous bind, and Kerberos user enumeration without locking accounts.
2. With one low-privilege domain credential, enumerate users, groups, computers, OUs, GPOs, trusts, delegation, ADCS, and BloodHound data. Save all raw outputs and note exact commands/versions/timestamps.
3. Identify at least three attack paths of different noise levels and explain prerequisites, detection events, and cleanup for each.
4. Write LDAP queries yourself for AS-REP, Kerberoast, unconstrained/constrained delegation, RBCD, LAPS, and adminCount; verify against BloodHound output.
5. Produce an AD inventory report: domains, DCs, FSMO, trusts, privileged groups, stale/service accounts, ADCS CAs/templates, GPO risks, high-risk ACL edges, and recommended remediation.

---

## References

- Microsoft Learn — [Active Directory Domain Services Overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview)
- Microsoft Learn — [Active Directory Technical Specification (`[MS-ADTS]`)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/)
- BloodHound Documentation — [BloodHound Community Edition Docs](https://bloodhound.specterops.io/)
- MITRE ATT&CK — [T1087.002: Domain Account Discovery](https://attack.mitre.org/techniques/T1087/002/) & [T1069.002: Domain Groups](https://attack.mitre.org/techniques/T1069/002/)
- Microsoft Learn — [Active Directory Schema / Attributes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/) and [FSMO Roles](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/fsmo-roles)
- Microsoft Learn — [Group Policy Overview](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh831791(v=ws.11))
- Certipy — [AD CS Enumeration & Attack Documentation](https://github.com/ly4k/Certipy/wiki)
- NetExec — [NetExec Wiki](https://www.netexec.wiki/)
- `adidnsdump` — [dirkjanm/adidnsdump](https://github.com/dirkjanm/adidnsdump)
- `windapsearch` — [ropnop/windapsearch](https://github.com/ropnop/windapsearch)
- `ldapdomaindump` — [dirkjanm/ldapdomaindump](https://github.com/dirkjanm/ldapdomaindump)
- `enum4linux-ng` — [cddmp/enum4linux-ng](https://github.com/cddmp/enum4linux-ng)
