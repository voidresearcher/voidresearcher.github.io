---
title: "Reconnaissance, OSINT & Port Scanning"
description: "Complete passive and active reconnaissance methodology: scope mapping, external OSINT, DNS/subdomain discovery, web content enumeration, and deep Nmap/RustScan workflows with OPSEC and firewall evasion."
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

Reconnaissance determines the outcome of an assessment before a single exploit is selected. Its goal is to turn an ambiguous scope (a company name, domain, or CIDR block) into a prioritized map of **live hosts, exposed protocols, software versions, trust relationships, and high-value identities**—while minimizing unnecessary noise and respecting engagement rules.

```text
Passive OSINT  ──>  Asset & DNS Discovery  ──>  Host & Port Scanning
                                                        │
Web / VHost / Tech Fingerprinting  <──  Service & Version Enumeration
```

---

## 1. Passive Reconnaissance & External OSINT

Passive reconnaissance collects intelligence without sending packets directly to target infrastructure.

| Source | What You Extract | Representative Tools / Queries |
|---|---|---|
| **ASN & Netblock Registry** | Owned IP ranges, cloud providers, hosting orgs | `whois`, `bgp.he.net`, `amass intel -org` |
| **Certificate Transparency** | Subdomains, internal naming conventions, staging hosts | `crt.sh`, `subfinder`, `assetfinder` |
| **Historical URLs & Archives** | Legacy endpoints, forgotten admin panels, parameters | `gau`, `waybackurls` |
| **Source Code & Secret Leaks** | API keys, `.env` files, VPN configs, internal hostnames | `gitleaks`, `trufflehog`, GitHub dorking |
| **Breach & Identity Corpora** | Username formats (`flast`, `first.last`), reused creds | Authorized breach feeds, LinkedIn employee enumeration |
| **Search Engine Dorking** | Exposed documents, login portals, directory listings | `site:example.com ext:pdf \| ext:xlsx \| inurl:admin` |

### Subdomain Discovery & Live Probing Pipeline

```bash
# 1. Passive subdomain aggregation
subfinder -d example.com -all -silent -o subs_passive.txt
curl -s "https://crt.sh/?q=%25.example.com&output=json" \
  | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u >> subs_passive.txt
sort -u subs_passive.txt -o subs.txt

# 2. Active DNS resolution and wildcard filtering
dnsx -l subs.txt -a -cname -resp -silent -o resolved.txt

# 3. Live HTTP probing with title, status, tech, and WAF detection
httpx -l subs.txt -status-code -title -tech-detect -cdn -web-server -o live_web.txt
```

> **OPSEC:** Passive sources never touch the target perimeter. Always exhaust CT logs, DNS history, and public repos before initiating active scans that can trigger IDS/WAF rate limits.

---

## 2. DNS Enumeration & Name Resolution Troubleshooting

Active Directory and multi-service enterprise environments depend heavily on DNS. Always query the target's authoritative DNS server directly when available.

```bash
# Query A, MX, TXT, NS, SOA, and SRV records
dig @<DNS_IP> example.com ANY +noall +answer
dig @<DNS_IP> _kerberos._tcp.example.com SRV +short
dig @<DNS_IP> _ldap._tcp.example.com SRV +short

# Attempt zone transfer (AXFR) — low noise, high impact if misconfigured
dig @<DNS_IP> example.com AXFR
```

### Troubleshooting Domain Resolution Failures

When hostnames like `dc01.corp.local` fail to resolve from Linux:

1. Check `/etc/resolv.conf` — confirm the target DC IP is listed **first** before public resolvers.
2. Disable or bypass conflicting `systemd-resolved` / DHCP overwrites during lab work.
3. Add verified host-to-IP mappings to `/etc/hosts` for Kerberos and virtual-host resolution (`Kerberos` **requires** hostnames, never raw IPs—using an IP silently falls back to NTLM).
4. Verify connectivity with `dig @<DC_IP> corp.local +time=2 +tries=1` and check UDP/TCP port 53 filtering.

---

## 3. Host Discovery & Full Port Scanning (Nmap)

A common mistake in real assessments and exams is scanning only the default top 1,000 TCP ports. Critical services (WinRM on `5985/5986`, ephemeral RPC, custom APIs, management consoles) frequently live outside the top 1,000.

### Standard Two-Phase TCP Workflow

```bash
# Phase 1: Fast full-range TCP port discovery
sudo nmap -p- --min-rate 2000 -T4 -Pn -n <TARGET_IP> -oN nmap/tcp_all.txt

# Phase 2: Targeted version & default NSE script scan on discovered ports
PORTS=$(grep -oP '^\d+(?=/tcp\s+open)' nmap/tcp_all.txt | paste -sd,)
sudo nmap -sC -sV -p "$PORTS" -Pn -n <TARGET_IP> -oA nmap/tcp_detailed
```

### Essential UDP Coverage

UDP scanning is slower, so prioritize high-signal enterprise ports:

```bash
# DNS (53), TFTP (69), Kerberos (88), NTP (123), SNMP (161), IKE (500), IPMI (623)
sudo nmap -sU -p 53,69,88,123,137,161,500,623 --open -T4 -Pn <TARGET_IP> -oN nmap/udp_top.txt
```

### Key Scan Type Reference

| Flag | Scan Type | How It Works | Trade-offs |
|---|---|---|---|
| `-sS` | TCP SYN (Half-Open) | Sends `SYN`, reads `SYN-ACK`/`RST`, resets before handshake finishes | Fast, requires root/CAP_NET_RAW |
| `-sT` | TCP Connect | Completes full 3-way handshake via OS `connect()` | Slower, logged by applications, no root needed |
| `-sU` | UDP Scan | Sends protocol probes; open\|filtered on silence | Slow due to ICMP rate limiting |
| `-sV` | Service Version | Banner grabbing & probe matching | Essential for CVE research; higher noise |
| `-sC` | Default NSE | Runs `default` category discovery/safe scripts | High signal; check individual scripts before stealth ops |
| `-Pn` | Skip Ping | Treats target as online even when ICMP is blocked | Required in firewalled/Windows environments |

### Safe & Targeted NSE Script Categories

Nmap organizes scripts into categories including `default`, `safe`, `discovery`, `vuln`, `auth`, and `intrusive`. You can inspect available scripts locally before running them:

```bash
ls /usr/share/nmap/scripts/smb-*.nse
grep -l 'categories.*safe' /usr/share/nmap/scripts/smb-*.nse
sudo nmap --script "smb-os-discovery,smb-security-mode,smb2-security-mode" -p 445 <TARGET_IP>
```

### Firewall & IDS Evasion Considerations

- `-f` / `--mtu <val>`: IP packet fragmentation (often defeated by modern stateful reassembly, useful only against legacy stateless ACLs).
- `--source-port 53` or `88`: Occasionally bypasses naive stateless firewall rules.
- `--max-rate <N>` / `-T2`: Throttles probe rate to stay below volumetric threshold alerts.
- `-D RND:5`: Decoy source IPs (ineffective across routed NAT/VPNs and still exposes your real IP).

> **Warning:** Aggressive timing (`-T5`, `--min-rate 10000`) causes dropped packets on unstable VPN links and produces false negatives. Prefer `--min-rate 1000–2500` with a verification re-scan on filtered ports.

---

## 4. Web Application & Virtual Host Discovery

Web surfaces routinely yield initial access through forgotten admin interfaces, hidden parameters, exposed backups, or virtual hosts sharing one IP address.

```bash
# Directory & file discovery
ffuf -u http://target.example/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -mc 200,204,301,302,307,401,403 -t 40 -o ffuf_dirs.json

# Virtual host (vhost) discovery — filter baseline response size (-fs)
ffuf -u http://target.example/ \
  -H "Host: FUZZ.target.example" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -fs <BASELINE_SIZE> -t 40

# Active crawling & JS endpoint extraction
katana -u http://target.example -d 3 -jc -silent -o crawled_urls.txt
```

Always inspect **HTML comments**, **response headers** (`Server`, `X-Powered-By`, `Content-Security-Policy`, `Set-Cookie`), **`robots.txt` / `sitemap.xml`**, and **client-side JavaScript bundles** for hardcoded API routes, internal domains, and auth flows.

---

## 5. Defensive Detection & Hardening

- **Perimeter Monitoring**: Alert on sequential port sweeps (`SYN` without `ACK` completion across high port ranges), repeated `AXFR` requests, and high-entropy `Host:` header fuzzing.
- **Hardening**: Disable DNS zone transfers except to authorized secondary servers, enforce strict egress/ingress allow-lists, strip verbose `Server`/`X-Powered-By` banners, and scan your own external attack surface continuously.

---

## Next Step

With live hosts, open ports, and DNS context mapped, proceed to **Chapter 02: Service & Protocol Enumeration** to systematically interrogate FTP, SMB, DNS, Email, RDP, WinRM, SNMP, and SQL databases.
