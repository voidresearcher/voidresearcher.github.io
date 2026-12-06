export interface LabEnvironment {
  id: string;
  title: string;
  category:
    | 'Windows Security Research Lab'
    | 'Active Directory Lab'
    | 'Linux Security Lab'
    | 'Containerization & Kubernetes Lab'
    | 'Red Team Infrastructure'
    | 'Cloud Infrastructure Lab';
  classification: 'Verified Repository' | 'Forked Study Reference' | 'Conceptual Topology';
  authorizationNotice: string;
  status: 'active' | 'reference' | 'conceptual';
  summary: string;
  purpose: string;
  components: string[];
  tools: string[];
  observables: string[];
  repoUrl?: string;
  repoLabel?: string;
  topologyDiagram: string;
}

export const LAB_ENVIRONMENTS: LabEnvironment[] = [
  {
    id: 'windows-kernel-lab',
    title: 'Windows Kernel & Ring 0 Telemetry Lab',
    category: 'Windows Security Research Lab',
    classification: 'Verified Repository',
    authorizationNotice: 'Isolated local VMware/VirtualBox Windows VM — snapshots taken before every simulation.',
    status: 'active',
    summary:
      'Hands-on Windows 10/11 test-mode virtual lab built around safe, observable Ring 3 to Ring 0 simulations: driver loading, IOCTL communication, kernel callbacks, minifilters, and Process Hollowing.',
    purpose:
      'Observe how kernel callbacks, driver device objects, VAD memory allocations, and Sysmon telemetry react to low-level Windows API and driver operations.',
    components: [
      'Windows 10/11 VM (4GB+ RAM, Test Signing & Local Kernel Debugging enabled via bcdedit)',
      '615-line annotated Process Hollowing C reference (Process_hollowing/process_hollowing.c)',
      'Driver & userland IOCTL communication walkthroughs (HelloDriver, IoctlDriver, TalkToDriver)',
      'Structured Lab Observation Templates (notes/observations.md) & 6 sequential lab guides',
    ],
    tools: ['WinDbg', 'Process Hacker 2', 'DebugView++', 'Sysmon', 'x64dbg', 'WDK + VS 2022'],
    observables: [
      'MEM_IMAGE to MEM_PRIVATE VAD region transitions during Process Hollowing',
      'PsSetCreateProcessNotifyRoutineEx callbacks firing and going silent on driver unload',
      'Event Viewer Event ID 7045 service/driver creation records',
      'FltMC minifilter stack visibility before and after filter registration',
    ],
    repoUrl: 'https://github.com/Nimesh-Nakum/windows-kernel-internals-lab',
    repoLabel: 'Nimesh-Nakum/windows-kernel-internals-lab',
    topologyDiagram: `┌─────────────────────────────────────────────────────────────────────┐
│ Isolated Windows 10/11 VM (Test Mode · Snapshot Before Every Run)   │
├─────────────────────────────────────────────────────────────────────┤
│  User Mode (Ring 3)                 │  Kernel Mode (Ring 0)         │
│  ├─ hollow.exe (C PoC)              │  ├─ HelloDriver.sys           │
│  ├─ TalkToDriver.exe                │  ├─ IoctlDriver.sys (IOCTL)   │
│  └─ Process Hacker 2 / x64dbg       │  └─ EDR_SIM / FILTER_SIM      │
│                                     │                               │
│  Observability: DebugView++ · WinDbg Local Kernel · Sysmon Events   │
└─────────────────────────────────────────────────────────────────────┘`,
  },
  {
    id: 'swath-kali-container',
    title: 'Containerized Kali Recon & Automation Sandbox',
    category: 'Linux Security Lab',
    classification: 'Verified Repository',
    authorizationNotice: 'Hardened Docker container with ScopeEnforcer wildcard checks and Phase 7 human confirmation gate.',
    status: 'active',
    summary:
      'Reproducible Kali Rolling Docker execution environment built for SWATH, isolating 19 Go, Python, and system security tools inside a resource-capped, non-root container.',
    purpose:
      'Guarantee consistent tool versions, prevent host resource exhaustion, enforce strict target scope rules, and capture SIEM-formatted JSON/CEF/LEEF telemetry.',
    components: [
      'kalilinux/kali-rolling:latest base image with non-root swath user (UID 1000)',
      'Docker Compose memory ceiling (3G limit in compose, 4GB target cap) and isolated bridge network',
      'Flask scan dashboard mapped on port 5000 with SQLite scan history (~/.swath/history.db)',
      'ScopeEnforcer (~/.swath/scope.json) + BudgetTracker request limits',
    ],
    tools: ['Docker', 'Docker Compose', 'Kali Linux', 'subfinder', 'httpx', 'katana', 'nuclei', 'dalfox'],
    observables: [
      'Structured JSONL event streams convertible to Splunk JSON, ArcSight CEF, and QRadar LEEF',
      'TagManager state transitions and confidence levels across 7 recon phases',
      'Checkpoint/resume state persistence (checkpoint.json)',
    ],
    repoUrl: 'https://github.com/SWATH-Project/SWATH---AI-Powered-Bug-Hunter',
    repoLabel: 'SWATH-Project/SWATH---AI-Powered-Bug-Hunter',
    topologyDiagram: `┌─────────────────────────────────────────────────────────────────────┐
│ Docker Bridge Network: swath (Isolated Execution Environment)       │
├─────────────────────────────────────────────────────────────────────┤
│  Container: swath-kali (kalilinux/kali-rolling · non-root uid=1000) │
│  ├─ OrchestratorV2 + TagManager + BudgetTracker + ScopeEnforcer     │
│  ├─ 19 Curated Tool Modules (Go binaries + Python + Wappalyzer)     │
│  ├─ Volumes: ./ -> /swath  |  ~/.swath -> /root/.swath              │
│  └─ Port 5000 -> Flask Intelligence & Output Dashboard              │
└─────────────────────────────────────────────────────────────────────┘`,
  },
  {
    id: 'ad-attack-defense-study',
    title: 'Active Directory Attack & Defense Study Environment',
    category: 'Active Directory Lab',
    classification: 'Forked Study Reference',
    authorizationNotice: 'Authorized home-lab Active Directory study paired with curated public TTP reference material.',
    status: 'reference',
    summary:
      'Active Directory authentication and attack-path study combining the forked AD-Attack-Defense TTP catalog with original deep-dive documentation on Kerberos and NTLM domain authentication.',
    purpose:
      'Map how domain discovery (DNS SRV, LDAP), Kerberos ticket issuance (AS-REQ/TGS-REQ), NTLM challenge-response, and AD CS/ACL misconfigurations operate end-to-end.',
    components: [
      'Original research guide & custom protocol flow diagrams (kerberos-flow.png, ntlm-flow.png)',
      'Curated reference repository covering Discovery, Privilege Escalation, Delegation, AD CS, and Containment',
      'Study notes on BloodHound / AD Miner Cypher auditing, Kerberoasting, AS-REP Roasting, and DCSync mechanics',
    ],
    tools: ['Active Directory DS', 'Kerberos', 'NTLM', 'LDAP', 'BloodHound', 'AD Miner'],
    observables: [
      'Domain Controller TGT/TGS ticket exchanges and PAC authorization structures',
      'Event patterns for SPN enumeration, delegation abuse, and replication rights (DCSync)',
    ],
    repoUrl: 'https://github.com/Nimesh-Nakum/AD-Attack-Defense',
    repoLabel: 'Nimesh-Nakum/AD-Attack-Defense (Fork)',
    topologyDiagram: `┌─────────────────────────────────────────────────────────────────────┐
│ Domain Study Architecture: corp.example.com (Conceptual/Lab Study)  │
├─────────────────────────────────────────────────────────────────────┤
│  Workstation (WS01$) ──DNS SRV──> Domain Controller (AD DS / KDC)   │
│         │                                │                          │
│         ├── Kerberos: AS-REQ/REP (TGT) ──┤                          │
│         ├── Kerberos: TGS-REQ/REP (ST) ──┤                          │
│         └── Target File/App Server <─────┘ (AP-REQ / NTLM Auth)     │
└─────────────────────────────────────────────────────────────────────┘`,
  },
  {
    id: 'k8s-cka-lab',
    title: 'Docker & Kubernetes CKA Study Lab',
    category: 'Containerization & Kubernetes Lab',
    classification: 'Forked Study Reference',
    authorizationNotice: 'Local Kind/Minikube cluster exercises from a forked 59-day Kubernetes study curriculum.',
    status: 'reference',
    summary:
      'Forked Certified Kubernetes Administrator (CKA) study repository containing 59 days of manifests, Dockerfiles, RBAC policies, NetworkPolicies, and Pod SecurityContext examples.',
    purpose:
      'Build practical familiarity with Kubernetes scheduling, multi-stage Docker builds, cluster networking, RBAC least privilege, and container isolation boundaries.',
    components: [
      'Kind multi-node cluster configurations (Day 08, Day 12, Day 47, Day 53)',
      'RBAC Roles, ClusterRoles, and Bindings (Day 36–37)',
      'Pod SecurityContext & Linux Capabilities manifests (Day 41)',
      'Calico NetworkPolicy isolation demos for frontend/backend/database tiers (Day 47)',
    ],
    tools: ['Kubernetes', 'Docker', 'Minikube', 'Kind', 'Calico', 'Helm', 'Kustomize'],
    observables: [
      'Pod capability dropping and non-root securityContext enforcement',
      'Namespace-level ingress/egress traffic filtering via NetworkPolicies',
    ],
    repoUrl: 'https://github.com/Nimesh-Nakum/Certified-Kubernatees-Administrator',
    repoLabel: 'Nimesh-Nakum/Certified-Kubernatees-Administrator (Fork)',
    topologyDiagram: `┌─────────────────────────────────────────────────────────────────────┐
│ Local Kind / Minikube Study Cluster (59-Day CKA Lab Manifests)      │
├─────────────────────────────────────────────────────────────────────┤
│  Control Plane ──> RBAC (Role / ClusterRole) + Gateway/Ingress      │
│  Worker Nodes  ──> Calico NetworkPolicies + Pod SecurityContext     │
│  Workloads     ──> Multi-stage Dockerfiles · StatefulSets · Helm    │
└─────────────────────────────────────────────────────────────────────┘`,
  },
  {
    id: 'red-team-infra-topology',
    title: 'Authorized Red Team Lab Infrastructure Topology',
    category: 'Red Team Infrastructure',
    classification: 'Conceptual Topology',
    authorizationNotice: 'Conceptual isolated lab reference for authorized operator exercises — no public C2 repository published.',
    status: 'conceptual',
    summary:
      'Conceptual segmentation model for isolating Kali operator workstations, Ubuntu redirector/infrastructure nodes, and Windows target VMs during authorized adversary simulation study.',
    purpose:
      'Keep offensive testing traffic strictly confined to host-only/NAT lab VLANs while observing endpoint telemetry (Process Hacker, Sysmon, Event Logs) on target VMs.',
    components: [
      'Operator Node (Kali Linux / Ubuntu): tooling execution (SWATH, ReflexionX) & proxy inspection',
      'Isolated Lab Segment: non-routable virtual network separating target VMs from host LAN',
      'Target Windows Nodes: instrumented with Sysmon, DebugView++, and Process Hacker for telemetry review',
    ],
    tools: ['Kali Linux', 'Ubuntu', 'VMware / VirtualBox', 'Docker', 'Sysmon'],
    observables: [
      'End-to-end network + endpoint correlation between operator probes and Windows host telemetry',
      'Strict isolation guarantees preventing accidental traffic outside lab targets',
    ],
    topologyDiagram: `┌─────────────────────────────────────────────────────────────────────┐
│ Conceptual Isolated Lab Network (No Production / External Exposure) │
├─────────────────────────────────────────────────────────────────────┤
│  [ Kali / Ubuntu Operator VM ] ──(Isolated Host-Only / Lab NAT)──┐  │
│    └─ SWATH Docker / ReflexionX / Proxy                          │  │
│                                                                  ▼  │
│  [ Target Windows VM(s) ] <── Sysmon + WinDbg + Event Viewer Logs   │
└─────────────────────────────────────────────────────────────────────┘`,
  },
];
