export interface SkillEntry {
  name: string;
  evidence: string;
  href?: string;
}

export interface SkillGroup {
  category: string;
  code: string;
  description: string;
  items: SkillEntry[];
}

export const SKILL_GROUPS: SkillGroup[] = [
  {
    category: 'Offensive Security',
    code: 'OFF_SEC',
    description: 'Reconnaissance orchestration, web exploitation research, and adversary methodology analysis.',
    items: [
      { name: 'Reconnaissance Automation (Subfinder, httpx, Katana, gau, naabu)', evidence: 'SWATH & ReflexionX', href: '/projects/swath/' },
      { name: 'Context-Aware XSS & CSP Bypass Analysis', evidence: 'ReflexionX 10-phase pipeline', href: '/projects/reflexionx/' },
      { name: 'Dalfox, XSStrike & Nuclei Integration', evidence: 'ReflexionX & SWATH modules', href: '/projects/reflexionx/' },
      { name: 'WAF Fingerprinting & Adaptive Throttling', evidence: 'SWATH WAF Evasion Engine & ReflexionX', href: '/projects/swath/' },
      { name: 'Active Directory Authentication Abuse Concepts', evidence: 'AD Under the Hood & AD-Attack-Defense', href: '/blog/active-directory-domain-authentication/' },
      { name: 'Reflective DLL Injection & Process Hollowing Analysis', evidence: 'Meterpreter Internals & Process Hollowing PoC', href: '/blog/meterpreter-internals/' },
    ],
  },
  {
    category: 'Windows Security',
    code: 'WIN_SEC',
    description: 'Windows OS internals, credential storage boundaries, kernel callbacks, and endpoint telemetry.',
    items: [
      { name: 'Win32 API vs. Native API (ntdll.dll / Syscalls)', evidence: 'Win32 vs Native API research article', href: '/blog/win32-api-vs-native-api/' },
      { name: 'Windows Kernel Drivers & IOCTL Communication', evidence: 'windows-kernel-internals-lab', href: '/projects/windows-kernel-internals-lab/' },
      { name: 'Kernel Callbacks & Minifilter Architecture', evidence: 'BYOVD Explained & Kernel Lab Docs 04–05', href: '/blog/byovd-explained/' },
      { name: 'LSASS, SAM, VTL1 & Credential Protection Boundaries', evidence: 'Why Attackers Love lsass.exe', href: '/blog/lsass-deep-dive/' },
      { name: 'DLL Search Order & Hijacking Analysis (ProcMon)', evidence: 'DLL Hijacking: Three Variants', href: '/blog/dll-hijacking/' },
      { name: 'Sysmon, Process Hacker 2, WinDbg & DebugView++', evidence: 'windows-kernel-internals-lab', href: '/labs/' },
    ],
  },
  {
    category: 'Operating Systems',
    code: 'OS_SYS',
    description: 'System internals and administration across Windows and Linux research environments.',
    items: [
      { name: 'Windows 10 / 11 (Lab VM Configuration & Kernel Debug)', evidence: 'windows-kernel-internals-lab', href: '/projects/windows-kernel-internals-lab/' },
      { name: 'Kali Linux (Rolling Container & Operator Tooling)', evidence: 'SWATH Dockerfile.kali & ReflexionX', href: '/projects/swath/' },
      { name: 'Ubuntu / Debian Linux Environments', evidence: 'ReflexionX & Dockerized workflows', href: '/labs/' },
      { name: 'Windows Registry, PE Format, PEB/TEB & VAD Trees', evidence: 'Windows Internals series', href: '/research/' },
    ],
  },
  {
    category: 'Networking',
    code: 'NET_PROTO',
    description: 'Protocol behavior underlying enterprise identity, web transport, and service discovery.',
    items: [
      { name: 'Kerberos (AS-REQ/REP, TGS-REQ/REP, TGT/ST) & NTLM', evidence: 'Active Directory Domain Authentication', href: '/blog/active-directory-domain-authentication/' },
      { name: 'DNS (SRV Records) & LDAP Directory Queries', evidence: 'AD Under the Hood', href: '/blog/active-directory-domain-authentication/' },
      { name: 'HTTP/HTTPS, CSP Headers, Cookies & Proxy Routing', evidence: 'ReflexionX & SWATH', href: '/projects/reflexionx/' },
      { name: 'Port & Service Discovery (naabu, httpx)', evidence: 'SWATH Phase 3 modules', href: '/projects/swath/' },
    ],
  },
  {
    category: 'Programming and Scripting',
    code: 'DEV_LANG',
    description: 'Languages used across security tools, kernel/WinAPI PoCs, and web engineering.',
    items: [
      { name: 'Python (Async/Threaded CLI, Playwright, LLM Orchestration)', evidence: 'SWATH & ReflexionX', href: '/projects/reflexionx/' },
      { name: 'C / C++ (Windows API & PE Parsing PoCs)', evidence: 'process_hollowing.c (615 lines)', href: '/projects/windows-kernel-internals-lab/' },
      { name: 'Bash Shell Scripting (Modular Phase Pipelines)', evidence: 'ReflexionX reflexionx.sh & phases/', href: '/projects/reflexionx/' },
      { name: 'PowerShell (File Automation, Logging, -WhatIf)', evidence: 'Rename-Files utility', href: '/projects/rename-files/' },
      { name: 'TypeScript / JavaScript (Astro, React, Node.js)', evidence: 'Portfolio, Knowledge-Base & law-for-all', href: '/about/' },
      { name: 'SQL (SQLite) & YAML / JSON Schema Design', evidence: 'SWATH Database & Methodology YAMLs', href: '/projects/swath/' },
    ],
  },
  {
    category: 'Cloud and Infrastructure',
    code: 'CLOUD_INFRA',
    description: 'Deployment pipelines, static hosting, and infrastructure-level security study.',
    items: [
      { name: 'Git & GitHub Actions (CI/CD Static Deployment)', evidence: 'Nimesh-Nakum.github.io deployment pipeline', href: '/projects/' },
      { name: 'Cloudflare Pages Static Deployment', evidence: 'Knowledge-Base deployment configuration', href: '/about/' },
      { name: 'Secret Scanning Integration (Gitleaks, TruffleHog)', evidence: 'SWATH Phase 2 modules', href: '/projects/swath/' },
      { name: 'LLM API Integration (OpenRouter, Multi-Provider Abstraction)', evidence: 'ReflexionX ai_core.py & SWATH AI engine', href: '/projects/reflexionx/' },
    ],
  },
  {
    category: 'Containerization',
    code: 'CONTAINERS',
    description: 'Container isolation, multi-stage builds, and Kubernetes cluster security fundamentals.',
    items: [
      { name: 'Docker & Docker Compose (Resource Limits, Non-Root Containers)', evidence: 'SWATH Dockerfile.kali & docker-compose.yml', href: '/projects/swath/' },
      { name: 'Kubernetes Manifests, RBAC & NetworkPolicies (Study)', evidence: 'Forked CKA 59-day study repo', href: '/labs/' },
      { name: 'Minikube & Kind Local Clusters (Study)', evidence: 'Forked CKA study labs', href: '/labs/' },
    ],
  },
  {
    category: 'Security Engineering',
    code: 'SEC_ENG',
    description: 'Building structured, observable, and defensible tooling and telemetry pipelines.',
    items: [
      { name: 'SIEM Event Normalization (Splunk JSON, ArcSight CEF, QRadar LEEF)', evidence: 'SWATH core/siem_formatter.py', href: '/projects/swath/' },
      { name: 'Headless Browser Execution Triage (Playwright Chromium)', evidence: 'ReflexionX xss_browser.py & poc_triage.py', href: '/projects/reflexionx/' },
      { name: 'Scope Enforcement, Request Budgeting & Checkpointing', evidence: 'SWATH ScopeEnforcer, BudgetTracker & checkpoint.py', href: '/projects/swath/' },
      { name: 'Diff Monitoring & Multi-Channel Alerting (Discord/Slack/Telegram)', evidence: 'SWATH DiffEngine & Notifier', href: '/projects/swath/' },
    ],
  },
];
