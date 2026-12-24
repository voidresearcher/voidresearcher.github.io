---
title: "Reconnaissance, OSINT & Port Scanning"
description: "First-principles passive and active reconnaissance methodology: external OSINT, DNS internals & troubleshooting, Nmap/RustScan TCP & UDP packet mechanics, complete tool syntax & flag breakdowns, web/vhost discovery, detection, and hardening."
chapter: 1
phase: "Recon & Discovery"
difficulty: "foundational"
order: 1
tags: ["reconnaissance", "osint", "nmap", "subdomains", "web-recon", "dns"]
relatedLinks:
  - label: "SWATH Recon Orchestrator"
    href: "/projects/swath/"
  - label: "Tag-Driven Recon & SIEM Telemetry"
    href: "/research/tag-driven-recon-and-siem-telemetry/"
---

## Operational Objective

Reconnaissance converts an ambiguous scope (an organization name, root domain, or CIDR range) into a structured, prioritized map of **live hosts, exposed protocols, software versions, DNS trust relationships, and human identities**—before a single exploit is chosen. Poor reconnaissance leads to missed services (such as WinRM on `5985`, custom APIs, or staging vhosts) and noisy blind scanning that alerts defenders prematurely.

```text
Passive OSINT  ──>  Asset & DNS Discovery  ──>  Host & Port Scanning
                                                        │
Web / VHost / Tech Fingerprinting  <──  Service & Version Enumeration
```

---

## 1. Passive Reconnaissance & External OSINT

Passive reconnaissance gathers intelligence from third-party registries, public archives, and certificate logs **without sending a single packet to target infrastructure**. Because no traffic touches the target perimeter, passive phases leave zero target-side IDS/WAF logs.

| Source | Underlying Artifact | Tools / Queries |
|---|---|---|
| **ASN & Netblock Registry** | BGP announcements, RIR allocations (ARIN/RIPE/APNIC) | `whois`, `amass intel -org`, `bgp.he.net` |
| **Certificate Transparency (CT)** | RFC 6962 public TLS cert logs issued by CAs | `crt.sh`, `subfinder`, `assetfinder` |
| **Historical URLs & Archives** | Wayback Machine / CommonCrawl snapshots | `gau`, `waybackurls` |
| **Source Code & Secret Leaks** | Public commits, CI configs, `.env` files, keys | `gitleaks`, `trufflehog`, GitHub search |
| **Identity & Username Formats** | Public employee names (`flast`, `first.last`), org charts | LinkedIn / authorized breach feeds |
| **Search Engine Dorking** | Indexed documents, admin panels, directory listings | `site:example.com ext:pdf \| ext:xlsx \| inurl:admin` |

### Complete Subdomain Discovery & Live Probing Pipeline

```bash
# 1. Passive subdomain discovery (subfinder aggregates 40+ passive APIs)
subfinder -d example.com -all -silent -o subs_passive.txt

# 2. Query Certificate Transparency logs directly & strip wildcards
curl -s "https://crt.sh/?q=%25.example.com&output=json" \
  | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u >> subs_passive.txt
sort -u subs_passive.txt -o subs.txt

# 3. Amass passive + ASN intelligence (maps related domains & CIDRs)
amass intel -org "Example Corp"
amass enum -passive -d example.com -o subs_amass.txt
cat subs_amass.txt subs.txt | sort -u -o subs_all.txt

# 4. Active DNS resolution (filter NXDOMAIN & detect wildcard DNS)
dnsx -l subs_all.txt -a -cname -resp -silent -o resolved.txt

# 5. Live HTTP/HTTPS probing with titles, technologies, CDN, and status codes
httpx -l subs_all.txt -status-code -title -tech-detect -cdn -web-server -threads 50 -o live_web.txt
```

**Key flag breakdown:**
- `subfinder -all -silent`: queries all configured passive sources (including slower ones) and outputs only bare hostnames for clean piping.
- `dnsx -a -cname -resp`: resolves `A` and `CNAME` records (dangling `CNAME` entries pointing to unclaimed SaaS/cloud buckets signal **subdomain takeover** candidates).
- `httpx -tech-detect -cdn`: fingerprints frameworks (Wappalyzer signatures) and flags Cloudflare/Akamai/Fastly fronts so you avoid scanning CDN IPs directly.

> **OPSEC:** Always exhaust CT logs, DNS history, and public repos before initiating active scanning against target ranges.

---

## 2. DNS Enumeration & Name Resolution Internals

Active Directory and multi-service enterprise environments depend directly on DNS for **service location**. Clients do not hardcode Domain Controller IPs—they query `SRV` records (`_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp.<domain>`).

### Authoritative DNS Queries (`dig`)

```bash
# Query common record types against the target's DNS server
dig @<DNS_IP> example.com A +short
dig @<DNS_IP> example.com MX +short
dig @<DNS_IP> example.com TXT +short          # Look for SPF, DKIM, MS365/verification tokens
dig @<DNS_IP> example.com NS +short
dig @<DNS_IP> example.com SOA +short

# Active Directory service discovery records
dig @<DNS_IP> _kerberos._tcp.example.com SRV +short
dig @<DNS_IP> _ldap._tcp.dc._msdcs.example.com SRV +short
dig @<DNS_IP> _gc._tcp.example.com SRV +short

# Reverse DNS lookup (PTR) across a subnet
dnsx -l cidrs.txt -ptr -resp -silent

# Attempt Zone Transfer (AXFR) — single TCP 53 query, dumps entire zone if allowed
dig @<DNS_IP> example.com AXFR
```

### Troubleshooting Domain Resolution Failures

When hostnames like `dc01.corp.local` fail to resolve from Linux:

1. Check `/etc/resolv.conf` — ensure the target DC IP is listed **first** before public resolvers (public DNS returns `NXDOMAIN` for `.local`/internal zones).
2. Add verified host-to-IP mappings to `/etc/hosts` when testing **Kerberos** or **virtual hosts**. Kerberos **requires hostnames matching the SPN**—connecting by raw IP silently forces fallback to NTLM.
3. Verify raw DNS reachability and latency:

```bash
dig @<DC_IP> corp.local +time=2 +tries=1
# Check whether TCP/UDP 53 is filtered:
nc -nvzu <DC_IP> 53
```

---

## 3. Host Discovery & Full Port Scanning (Nmap & RustScan)

Scanning only the default top 1,000 TCP ports routinely misses critical services: WinRM (`5985/5986`), Redis (`6379`), Elasticsearch (`9200`), Docker API (`2375`), Prometheus (`9090`), and custom internal apps.

### How TCP & UDP Scan States Work Internally

| Scan Flag | Packet Exchange | `open` Signal | `closed` Signal | `filtered` Signal |
|---|---|---|---|---|
| **`-sS` (SYN)** | Sends `SYN` (never finishes handshake) | `SYN-ACK` (scanner sends `RST`) | `RST` | No response / ICMP unreach |
| **`-sT` (Connect)** | OS `connect()` full 3-way handshake | `SYN-ACK` → `ACK` | `RST` | Timeout / ICMP unreach |
| **`-sU` (UDP)** | Protocol-specific UDP payload | UDP reply packet | ICMP Type 3 Code 3 (`Port Unreachable`) | Silence (`open\|filtered`) |
| **`-sA` (ACK)** | Sends bare `ACK` (maps stateless ACLs) | Never determines open | `RST` (`unfiltered`) | No response (`filtered`) |

### Standard Two-Phase TCP Workflow

```bash
mkdir -p nmap

# Phase 1: Fast full-range TCP discovery (all 65,535 ports)
sudo nmap -p- --min-rate 2000 -T4 -Pn -n <TARGET_IP> -oN nmap/tcp_all.txt

# Phase 2: Targeted version detection & default NSE scripts on open ports only
PORTS=$(grep -oP '^\d+(?=/tcp\s+open)' nmap/tcp_all.txt | paste -sd,)
sudo nmap -sC -sV -p "$PORTS" -Pn -n <TARGET_IP> -oA nmap/tcp_detailed
```

**Fast alternative with RustScan** (hands off open ports directly to Nmap):

```bash
rustscan -a <TARGET_IP> --ulimit 5000 -b 1500 -- -sC -sV -Pn -oA nmap/rust_scan
```

**Flag breakdown:**
- `-p-`: scans ports `1–65535` instead of top `1000`.
- `--min-rate 2000`: sends at least 2,000 packets/sec (keep around `1000–2500` over VPNs to avoid packet drops and false negatives).
- `-Pn`: skips ICMP/TCP host discovery pings (essential when Windows Firewall drops ICMP echo).
- `-n`: disables reverse DNS lookups (speeds up scans substantially and avoids extra DNS noise).
- `-oA`: writes `.nmap`, `.xml`, and `.gnmap` simultaneously (`.xml` imports cleanly into tools like `EyeWitness`, `aquatone`, and reporting parsers).

### Priority UDP Coverage

```bash
# DNS (53), TFTP (69), Kerberos (88), NTP (123), NetBIOS (137), SNMP (161), IKE (500), IPMI (623)
sudo nmap -sU -p 53,69,88,123,137,161,500,623 --open -T4 -Pn <TARGET_IP> -oN nmap/udp_top.txt
```

### Targeted NSE Script Inspection

```bash
# Discover available SMB scripts and inspect safe category scripts before running
ls /usr/share/nmap/scripts/smb-*.nse
grep -l 'categories.*safe' /usr/share/nmap/scripts/smb-*.nse

# Run specific low-impact discovery scripts
sudo nmap --script "smb-os-discovery,smb-security-mode,smb2-security-mode" -p 445 <TARGET_IP>
sudo nmap --script "ssl-enum-ciphers,http-title,http-headers" -p 443 <TARGET_IP>
```

### Firewall & IDS Considerations

- `-f` / `--mtu <bytes>`: IP fragmentation (mostly defeated by stateful firewalls performing packet reassembly).
- `--source-port 53` or `88`: occasionally bypasses naive stateless ACLs permitting DNS/Kerberos return traffic.
- `--max-rate <N>` / `-T2`: slows probing to remain beneath volumetric threshold alerts.
- `-D RND:5`: decoy IPs (ineffective across routed NAT/VPNs and still exposes your real source IP).

---

## 4. Web Content, Parameter & Virtual Host Discovery

Web applications frequently expose hidden admin consoles, API docs (`/swagger`, `/openapi.json`), backup archives (`.bak`, `.zip`, `.git`), or additional **virtual hosts** sharing a single IP address (routed via the HTTP `Host:` header).

```bash
# Directory & extension discovery with ffuf
ffuf -u http://target.example/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -e .php,.bak,.txt,.json,.config,.old \
  -mc 200,204,301,302,307,401,403 \
  -t 40 -o ffuf_dirs.json -of json

# Recursive discovery with feroxbuster (auto-calibrates wildcard responses)
feroxbuster -u http://target.example -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt \
  -x php,html,js,txt -t 30 -o ferox.txt

# Virtual host (vhost) discovery — filter baseline response size (-fs) or word count (-fw)
ffuf -u http://target.example/ \
  -H "Host: FUZZ.target.example" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -fs <BASELINE_SIZE> -t 40

# Active crawling & JavaScript endpoint extraction with katana
katana -u http://target.example -d 3 -jc -silent -o crawled_urls.txt

# Query parameter discovery (hidden GET/POST params) with arjun
arjun -u http://target.example/api/user -m GET -oJ params.json
```

**Always inspect manually before fuzzing:**
- HTML comments, `robots.txt`, `sitemap.xml`, `/.well-known/`
- Response headers (`Server`, `X-Powered-By`, `Content-Security-Policy`, `Access-Control-Allow-Origin`, `Set-Cookie` flags)
- Client-side JavaScript bundles for hardcoded API routes, feature flags, and internal hostnames.

---

## 5. Defensive Detection & Hardening

- **Detection:** Alert on sequential `SYN` sweeps without completing handshakes across wide port ranges, unauthorized `AXFR` attempts, repeated `NXDOMAIN` bursts (DNS brute-forcing), and abnormal `Host:` header entropy on reverse proxies.
- **Hardening:** Restrict `AXFR` to authorized secondary DNS servers only, enforce strict ingress firewall allow-lists, strip verbose `Server`/`X-Powered-By` banners, remove dangling DNS `CNAME` records, and monitor Certificate Transparency logs continuously for unexpected certificate issuance.

---

## References

- Nmap Project — [Nmap Reference Guide (Scan Techniques & NSE)](https://nmap.org/book/man.html)
- RFC 6962 — [Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962)
- ProjectDiscovery — [`subfinder`, `dnsx`, `httpx`, `katana` Documentation](https://docs.projectdiscovery.io/)
- MITRE ATT&CK — [T1595: Active Scanning](https://attack.mitre.org/techniques/T1595/) & [T1596: Search Open Technical Databases](https://attack.mitre.org/techniques/T1596/)
