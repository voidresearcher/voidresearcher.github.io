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

## 5. Mechanics, Limits & Operational Pitfalls

### Passive OSINT Is Not Zero-Risk or Complete
Passive sources do not send packets to the target, but they can be incomplete, stale, or polluted. CT logs record certificates but not necessarily every live service (internal names, wildcard certs, non-TLS services); historical archives may include third-party links; subdomain aggregators overlap and miss private sources. Scope and attribution still matter: a hostname containing the target's name may be owned by a third party, and cloud/CDN IPs must not be scanned directly without confirming ownership. Treat OSINT results as candidate hypotheses with source and timestamp, not facts.

### DNS Resolution Mechanics That Change Recon Results
A recursive resolver walks from root hints to the authoritative nameserver, caching answers according to TTL; negative answers (NXDOMAIN/NODATA) can also be cached, so repeated queries can hide transient records. Useful checks:

- **CNAME chains:** `dnsx -cname` reveals the real canonical target; a chain ending in an unclaimed cloud bucket/SaaS endpoint is a takeover candidate, but only if the service actually allows claiming and the record is not protected by other controls.
- **Wildcard DNS:** an authoritative server may return the same A/AAAA record for any random name. Resolve several random labels and compare before flagging subdomains; otherwise every fuzzed name looks alive.
- **SRV and TXT records:** `_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp.<domain>`, `_kerberos._udp.<domain>`, `_kpasswd._tcp.<domain>`, and `_gc._tcp.<domain>` reveal AD service location; TXT records can expose SPF/DKIM/DMARC configuration and SaaS ownership verification tokens.
- **Zone transfers (AXFR/IXFR):** AXFR requires TCP/53 and an authoritative server configured to allow the querying IP; modern AD DNS and hardened public DNS refuse by default. A successful transfer is a misconfiguration finding, not a default.
- **Resolution failures:** internal names often depend on correct resolver/search-domain configuration; `systemd-resolved`/VPN split-DNS or `/etc/hosts` precedence can cause the host to query public resolvers and return NXDOMAIN. Verify with `dig @<resolver>` directly and inspect `resolvectl status` where applicable. Kerberos service-ticket paths require SPN/hostname alignment; connecting by IP can change which authentication mechanism is negotiated.

### TCP/UDP Scanning Semantics and False Negatives
SYN scanning (`-sS`) requires raw sockets/privileges and sends a RST on SYN-ACK to avoid completing the connection; connect scanning (`-sT`) uses the OS stack and is more compatible with restrictive local environments but produces full connection logs on the target. Both can miss open ports when firewalls rate-limit or drop probes, when IDS/IPS sends resets, or when `--min-rate` exceeds path capacity. UDP scanning is inherently slow and noisy because most services do not reply to arbitrary payloads; silence is `open|filtered`, not proof of closed. ICMP unreachable responses may be filtered, so `-Pn` and retries are often needed. Verified open-port data should be reviewed before running intrusive NSE scripts; NSE categories (`default`, `safe`, `discovery`, `intrusive`, `vuln`) differ in impact, and some scripts can degrade or crash fragile services.

### Web Enumeration and Vhost Pitfalls
Directory brute-force results depend heavily on wordlists and response calibration: dynamic 404 pages, WAF soft-blocks, localization, and redirects to login can all create false positives unless baseline comparisons are tuned (`-fs`, `-fw`, `-fc`). Host-header vhost discovery only works when the front end routes by `Host` and the baseline response differs; TLS SNI and HTTP/2 `:authority` may need separate handling. Crawling authenticated areas requires session cookies/tokens, and JavaScript-rendered routes may require a headless browser or API discovery rather than static crawling. Respect robots/authorization scope and rate limits; avoid destructive or state-changing requests during discovery.

### Telemetry and Detection Notes
DNS, firewall/proxy, web server, and endpoint logs may show different fragments of the same reconnaissance: resolver queries (AXFR, high-entropy subdomains), SYN scans with short-lived connections, repeated HTTP 404/403 bursts, unusual `Host` headers, and web crawling user agents. Detection should baseline legitimate asset discovery and focus on volume, breadth, and sequencing. Encrypted DNS, distributed source IPs, and passive-only steps can leave little target-side telemetry; absence of logs is not absence of activity.

---

## 6. Defensive Detection & Hardening

- **Detection:** Alert on sequential `SYN` sweeps without completing handshakes across wide port ranges, unauthorized `AXFR` attempts, repeated `NXDOMAIN` bursts (DNS brute-forcing), and abnormal `Host:` header entropy on reverse proxies.
- **Hardening:** Restrict `AXFR` to authorized secondary DNS servers only, enforce strict ingress firewall allow-lists, strip verbose `Server`/`X-Powered-By` banners, remove dangling DNS `CNAME` records, and monitor Certificate Transparency logs continuously for unexpected certificate issuance.

---

## 7. Engagement Scoping, Asset Inventory & Rules of Engagement

Reconnaissance starts with **authorization and scope**, not a scanner. Before touching any target, convert the contract and Rules of Engagement (RoE) into a machine-readable target list containing:

| Field | Why It Matters | Example |
|---|---|---|
| Root domains / acquisitions | Subsidiaries and acquired brands often inherit weak DNS or mail controls | `example.com`, `example.co.uk`, `acquired.example` |
| CIDR ranges / ASNs | Needed for network scanning and ownership validation | `203.0.113.0/24`, `AS64500` |
| Cloud tenants / app IDs | SaaS, Entra ID, AWS accounts, and GCP projects may sit outside corporate IP ranges | Tenant ID, AWS account ID |
| Explicit exclusions | Shared hosting, third-party SaaS, production OT, emergency services | `payments.partner.example`, `198.51.100.0/24` |
| Testing windows / rate limits | Avoid peak traffic, fragile medical/industrial devices, or partner dependencies | 22:00–05:00 UTC; max 500 pps |
| Emergency contacts & stop code | Deconfliction when blue team detects activity or a production issue occurs | Phone, Signal, Slack channel |
| Evidence handling rules | What may be captured, redacted, retained, and deleted | Redact PII; encrypt loot at rest |

Maintain **one source of truth** (for example `scope.yaml`) and generate scanner inputs from it. Never scan a hostname simply because it contains the client's name: validate ownership through WHOIS/RDAP, DNS delegation, TLS certificate ownership, cloud metadata, or written confirmation. CDN, WAF, and shared-hosting IPs are frequently shared by many unrelated customers—scanning the CDN edge can affect or implicate third parties.

```yaml
# scope.yaml — example authorized engagement scope
engagement: "EXAMPLE-RT-2026-01"
authorized_by: "CISO / signed SOW dated YYYY-MM-DD"
domains:
  - example.com
  - corp.example.com
cidrs:
  - 203.0.113.0/24
cloud:
  entra_tenant: "00000000-0000-0000-0000-000000000000"
  aws_accounts: ["111122223333"]
exclude:
  - "*.partner.example"
  - "198.51.100.0/24"
rate_limit:
  max_pps: 500
  windows_utc: ["22:00-05:00"]
stop_contact: "SOC +1-555-0100 / red-team-lead@example.test"
```

### Passive vs. Semi-Passive vs. Active

- **Passive:** queries third-party services only (CT logs, archives, WHOIS/RDAP, Shodan/Censys, search engines, GitHub). The target receives no direct packets, although third-party services may later notify them.
- **Semi-passive:** resolves the client's authoritative DNS and fetches public web assets directly, or uses low-volume requests that resemble normal browsing. Logs appear at DNS/web tiers.
- **Active:** port scanning, directory brute force, service enumeration, and vulnerability probing. Expect firewall, IDS/IPS, WAF, endpoint, and honeytoken telemetry.

### Practical OSINT Sources

| Category | Queries / Tools | What to Extract |
|---|---|---|
| Registry / ownership | `whois`, `rdap`, `whoisjs`, RIR databases, `bgp.he.net`, `asnmap` | Registrant org, abuse contacts, ASNs, netblocks, peer relationships |
| DNS / certificates | `crt.sh`, `certspotter`, `subfinder`, `dnsx`, `tlsx`, `openssl s_client` | Subdomains, SANs, wildcard names, issuers, expiry, dangling CNAMEs |
| Search engines | Google/Bing dorks, Shodan, Censys, FOFA, Netlas, GreyNoise | Exposed services, default pages, technologies, internet-exposed management panels |
| Archives | Wayback Machine, Common Crawl, `gau`, `waybackurls` | Old endpoints, forgotten parameters, JS bundles, backup files |
| Code & secrets | GitHub/GitLab search, `gitleaks`, `trufflehog`, `noseyparker` | API keys, internal hostnames, CI configs, Terraform, `.env` files |
| Email & identity | `theHarvester`, `holehe`, `h8mail` (authorized data), LinkedIn/company site | Username format, mail provider, SPF/DKIM/DMARC posture, breach exposure |
| Metadata | `exiftool`, `metagoofil`, `pdfinfo` | Usernames, internal paths, software versions in public documents |
| Mobile / cloud | APK/IPA static analysis, public cloud storage enumeration | API endpoints, hardcoded keys, bucket/blob names, tenant IDs |

```bash
# RDAP / WHOIS and ASN mapping
whois example.com | head -60
curl -s "https://rdap.org/domain/example.com" | jq '.entities[].vcardArray? // empty'
asnmap -d example.com -o asn.txt
nmap --script asn-query --script-args asn-query.domain=example.com <TARGET_IP>

# TheHarvester: subdomains, emails, IPs, and URLs from public sources
theHarvester -d example.com -b crtsh,dnsdumpster,duckduckgo,bing -l 500 -f harvester.html

# Certificate SAN and TLS metadata extraction
openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
tlsx -u example.com -san -cn -issuer -expired -silent

# GitHub secret/code search examples (use organization/scope approved)
gitleaks detect --source ./cloned-repo --report-format json --report-path leaks.json
trufflehog github --org=example-org --json > trufflehog.json
```

**Metadata caution:** public PDFs and Office documents often include author names, workstation names, internal paths, and software builds. Extract metadata, but do not publish sensitive personal data outside the engagement report.

### Subdomain Takeover Triage

A dangling `CNAME` points to a third-party service (S3 bucket, Azure blob, Heroku, GitHub Pages, Fastly, etc.) that no longer exists or is unclaimed. This is only exploitable if (a) the DNS record still resolves to the provider, (b) the provider allows an unauthenticated user to claim that exact resource name, and (c) the client authorizes testing the takeover. Verify with DNS chains and provider-specific fingerprints rather than assuming every 404 CNAME is vulnerable.

```bash
# Resolve CNAME chains and check for HTTP fingerprints
dnsx -d example.com -cname -resp -silent
subfinder -d example.com -all -silent | dnsx -silent -resp -cname | tee cnames.txt
nuclei -l live_hosts.txt -t http/takeovers/ -severity info,low,medium,high,critical -o takeover_candidates.txt
# Manual confirmation is mandatory before claiming a takeover.
```

### Cloud Storage & Public Asset Checks

```bash
# Enumerate public cloud storage naming patterns (authorized scope only)
cloud_enum -k example -k example-corp -l cloud_enum.txt
s3scanner scan --bucket-file buckets.txt --outfile s3_results.txt
# AWS CLI against an explicitly authorized bucket
aws s3 ls s3://example-public-bucket/ --no-sign-request
aws s3api get-bucket-acl --bucket example-public-bucket --no-sign-request
# Azure blob container (public access only)
az storage container list --account-name examplestorage --auth-mode login
```

Check bucket policies, ACLs, static website hosting, versioning, and whether listing is enabled. Do not download personal data; record only proof-of-exposure metadata required for the report.

---

## 8. Network Scanning at Depth: Masscan, Naabu, IPv6 & TLS

### Fast Discovery vs. Reliable Verification

| Tool | Strength | Main Risk / Limitation |
|---|---|---|
| `masscan` | Extremely fast asynchronous SYN scan across large CIDRs | Its own TCP stack can desynchronize or miss stateful replies; not ideal for service detection; easy to overrun rate limits |
| `naabu` | Fast Go scanner, good for pipelines, supports top ports and exclude lists | Requires privilege for SYN mode; output still needs Nmap verification |
| `nmap` | Accurate state machine, OS/version detection, NSE, output formats | Slower across large ranges; noisy if `-T4`/`--min-rate` is too aggressive |
| `rustscan` | Quickly identifies open ports then hands them to Nmap | Needs tuning; large batches can trigger rate limits |
| `zmap`/`masscan` | Internet-scale surveys | Only appropriate with explicit large-scope authorization and coordinated rate control |

```bash
# Large authorized range discovery (keep rate conservative)
sudo masscan 203.0.113.0/24 -p1-65535 --rate 1000 -oL masscan.lst
awk '/open/{print $4}' masscan.lst | sort -u > open_ports.txt

# Naabu with exclusions and CDN filtering
naabu -host 203.0.113.10 -p - -exclude-ports 9100,9200 -rate 500 -o naabu.txt

# Verify every discovered port with Nmap version + default scripts
sudo nmap -sCV -Pn -n -p "$(paste -sd, open_ports.txt)" 203.0.113.10 -oA verified
```

### IPv6 and Network-Layer Recon

IPv6 is frequently less monitored than IPv4. Hosts may have link-local (`fe80::/10`), unique local (`fc00::/7`), or global addresses, and neighbor discovery can reveal live hosts even when ICMPv4 is blocked.

```bash
ip -6 addr; ip -6 route; ip -6 neigh show
sudo nmap -6 -sn -PE -PS443 -PA80 -PU53 -n <IPV6_PREFIX>
sudo nmap -6 -sS -Pn -n -p 80,443,445,3389,5985 <IPV6_ADDR>
# Check for router advertisements / rogue RA exposure (lab or authorized network only)
sudo rdisc6 <INTERFACE>
# Enumerate IPv6 DNS records
dig AAAA example.com +short; dig @<DNS_IP> example.com AAAA +short
```

IPv6 firewalls often allow link-local neighbor discovery and router advertisements while blocking inbound TCP. Do not assume IPv4 ACLs apply to IPv6; verify both stacks during enumeration and remediation.

### TLS/SSL Recon and Certificate Inventory

```bash
# Quick TLS handshake, certificate chain, and cipher info
openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null 2>/dev/null | openssl x509 -noout -text
sslscan example.com
testssl.sh --fast example.com
# Enumerate virtual hosts and certificate names from TLS handshakes
tlsx -l hosts.txt -san -cn -tls-version -cipher -silent -o tls.txt
# Check for expiring/mismatched/self-signed certs in a scope
nmap -p443 --script ssl-cert,ssl-enum-ciphers <TARGET_IP>
```

Certificate Transparency (`crt.sh`) reveals historically issued names even if DNS records were later removed. Cross-check names against current DNS and web responses; an old certificate may identify a forgotten staging or VPN hostname. Also note **CAA** records and whether any CA can issue for the domain.

### Screenshots, Crawling & Nuclei Triage

```bash
# Capture HTTP screenshots for visual triage (headless browser required)
gospider -S targets.txt -o spider_out -c 10 -d 3 --sitemap --robots --other-source
# Or use aquatone/eyewitness/gowitness depending on installed tooling
gowitness file -f live_urls.txt -P screenshots/ --threads 8

# Safe/vulnerability-check template scan (validate every finding manually)
nuclei -l live_urls.txt -severity low,medium,high,critical -rl 25 -c 25 -o nuclei.txt
nuclei -l live_urls.txt -tags cve -severity high,critical -o nuclei_cve.txt
```

Nuclei templates are signature-based. A template match is a **lead**, not proof: version banners can be spoofed, default credentials may not apply, and a vulnerable component may be disabled behind a WAF. Reproduce with a minimal manual request before reporting.

---

## 9. Web, JavaScript & API Reconnaissance Deep Dive

### HTTP Fingerprinting and Header Analysis

```bash
curl -sSIL https://example.com/ | sed -n '1,80p'
curl -sS -D - https://example.com/ -o /dev/null
whatweb -a 3 https://example.com/
wafw00f https://example.com/
httpx -u https://example.com -tech-detect -status-code -title -web-server -cdn -tls-grab -json
```

Look for `Server`, `X-Powered-By`, `Via`, `CF-*`, `Set-Cookie` attributes, `Content-Security-Policy`, CORS headers, GraphQL endpoints, and error stack traces. Header values can be misleading or stripped by a reverse proxy; compare multiple paths, HTTP/2 vs HTTP/1.1, and alternative hostnames.

### Crawling, URL Mining & JavaScript Endpoint Extraction

Modern single-page applications hide routes and API calls in JavaScript bundles. Combine historical archives with live crawling and static JS analysis:

```bash
# Historical URLs and parameters
gau example.com | tee gau.txt
waybackurls example.com | tee wayback.txt
cat gau.txt wayback.txt | sort -u > urls_all.txt

# Live crawl (JS-aware) and link collection
katana -u https://example.com -d 4 -jc -kf all -silent -o katana.txt
gospider -S live_urls.txt -o spider -c 10 -d 4 --js --sitemap --robots
hakrawler -url https://example.com -depth 3 -plain | sort -u > hakrawler.txt

# Extract endpoints from local JS files
cat js_urls.txt | while read u; do curl -sS "$u" -o "js/$(basename "$u")"; done
# LinkFinder: python3 linkfinder.py -i js/ -o cli
# jsluice (Go): jsluice urls js/*.js
# Also grep for API paths, tokens, and graph endpoints
rg -n --no-heading -i '(/api/|graphql|swagger|openapi|token|apikey|secret|ws://|wss://|firebase|s3\.)' js/
```

Use source maps (`//# sourceMappingURL=...`) and webpack chunks to recover original source when misconfigured. Never treat a hardcoded secret as permission to use it beyond scope; document exposure as a finding. Check `robots.txt`, `sitemap.xml`, `security.txt`, `.well-known/`, OpenAPI/Swagger `/docs`, `/api-docs`, GraphQL introspection, and mobile app API endpoints.

### Directory, File & Parameter Discovery Tuning

```bash
# Calibrated directory/file discovery using response filters
ffuf -u https://example.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -mc 200,204,301,302,307,401,403,405 \
  -fs 1234 -t 30 -o ffuf_dirs.json -of json

# Recursive with feroxbuster and automatic wildcard filtering
feroxbuster -u https://example.com -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt \
  -x php,aspx,jsp,json,yml,yaml,bak,zip,tar.gz -t 25 -r --auto-tune -o ferox.txt

# Parameter discovery on GET/POST endpoints
arjun -u "https://example.com/search?q=test" -m GET -oJ arjun_get.json
arjun -u https://example.com/api/login -m POST -oJ arjun_post.json

# Vhost fuzzing with Host header (baseline size filter avoids wildcard noise)
ffuf -u https://example.com/ -H "Host: FUZZ.example.com" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -fs 4321 -mc 200,301,302,403 -t 20
```

**Wordlist strategy:** separate wordlists by objective (directories, files/extensions, API endpoints, parameters, vhosts, usernames, passwords, DNS). Start with small high-signal lists, then expand. SecLists categories such as `Discovery/Web-Content/`, `Discovery/DNS/`, `Discovery/Parameters/`, `Fuzzing/`, and `Usernames/` are useful starting points, but custom lists built from the target's technology, JavaScript strings, and application vocabulary often find more.

### API, GraphQL and Mobile Surface

- **REST:** discover `/api/v1`, `/api/v2`, `/swagger.json`, `/openapi.yaml`, `/graphql`, `/health`, `/actuator`, `/metrics`, `/debug`; compare documented vs undocumented endpoints and HTTP methods.
- **GraphQL:** send introspection queries (`query { __schema { types { name fields { name } } } }`) only if in scope; test batching, aliases, field suggestions, depth limits, and authorization on every resolver instead of only the UI.
- **Mobile apps:** decompile APK (`jadx`, `apktool`) or inspect iOS bundles; look for hardcoded URLs, API keys, certificate pinning, exported activities, deep links, and insecure storage. Confirm whether the mobile backend is in scope before testing.
- **SPA authentication:** inspect token storage (`localStorage`, cookies), refresh flows, OAuth redirect URIs, and client-side authorization checks; always verify server-side enforcement.

### Recon Automation and Evidence Discipline

A repeatable pipeline is more valuable than a pile of raw output:

1. **Input normalization:** deduplicate domains, URLs, IPs; remove wildcards and known exclusions.
2. **Tool verification:** record exact tool versions, wordlists, and command lines.
3. **Output layout:** `recon/<domain>/{dns,http,web,vulns,evidence}/` with timestamps.
4. **Structured formats:** JSON/JSONL where possible (`httpx -json`, `ffuf -of json`, `nuclei -jsonl`) for correlation and reporting.
5. **Human triage:** mark each asset as `in-scope/out-of-scope`, `confirmed/false-positive`, and `high-value/low-value`.
6. **OPSEC review:** verify egress IPs, user-agents, DNS resolvers, scan rate, and whether any tool phoning home (for example Shodan API, telemetry) violates engagement rules.

```bash
# Minimal reproducible pipeline with logging
mkdir -p recon/http recon/dns recon/evidence
subfinder -d example.com -all -silent | sort -u > recon/dns/subs.txt
dnsx -l recon/dns/subs.txt -a -cname -resp -json -o recon/dns/resolved.jsonl
httpx -l recon/dns/subs.txt -status-code -title -tech-detect -tls-grab -json -o recon/http/live.jsonl
cat recon/http/live.jsonl | jq -r 'select(.status_code >= 200 and .status_code < 400) | .url' \
  | sort -u > recon/http/live_urls.txt
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -mc 200,204,301,302,307,401,403 -t 20 -o recon/http/ffuf_common.json -of json
```

**OPSEC note:** automated recon can be attributed through API keys, DNS resolvers, ASN, default User-Agent strings, and scan cadence. Use dedicated engagement infrastructure per RoE, avoid leaking client data to third-party APIs not approved in the contract, and keep a per-command timestamped operator log.

---

## 10. Lab Exercises & Self-Assessment

Use isolated labs (HTB/THM boxes, local VMs, or your own domains) to practice the full loop without touching unauthorized systems:

1. Given only a root domain, produce passive subdomains from CT logs, DNS archives, and search engines; verify current resolution with `dnsx`/`dig`.
2. Perform a two-phase TCP scan, identify service versions, and build an asset inventory with evidence and confidence levels.
3. Crawl a JavaScript-heavy site, recover API endpoints from bundles/source maps, and test hidden parameter discovery with `ffuf`/`arjun`.
4. Identify a deliberately misconfigured TLS cert, missing SPF/DMARC, and a dangling CNAME in a lab domain; document remediation.
5. Write a scope guardrail script that rejects out-of-scope targets before any scanner runs.

---

## References

- Nmap Project — [Nmap Reference Guide (Scan Techniques & NSE)](https://nmap.org/book/man.html)
- RFC 6962 — [Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962)
- RFC 1035 — [Domain Names — Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035)
- ProjectDiscovery — [`subfinder`, `dnsx`, `httpx`, `katana` Documentation](https://docs.projectdiscovery.io/)
- MITRE ATT&CK — [T1595: Active Scanning](https://attack.mitre.org/techniques/T1595/) & [T1596: Search Open Technical Databases](https://attack.mitre.org/techniques/T1596/)
- ProjectDiscovery — [`nuclei`](https://docs.projectdiscovery.io/tools/nuclei/overview), [`naabu`](https://docs.projectdiscovery.io/tools/naabu/overview), [`tlsx`](https://github.com/projectdiscovery/tlsx)
- OWASP — [Web Security Testing Guide: Information Gathering](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/)
- PortSwigger — [Web Security Academy: Recon and Mapping](https://portswigger.net/web-security)
- SecLists — [SecLists Wordlists](https://github.com/danielmiessler/SecLists)
- RFC 8446 — [The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)
