export const SITE = {
  name: 'Nimesh Nakum',
  handle: 'Nimesh-Nakum',
  role: 'Offensive Security Research & Tooling',
  title: 'Nimesh Nakum — Offensive Security Research & Projects',
  shortTitle: 'Nimesh Nakum',
  description:
    'Technical write-ups, Windows internals research, Active Directory authentication mechanics, and offensive security tooling by Nimesh Nakum.',
  url: 'https://voidresearcher.github.io',
  headline: 'Inside Systems.',
  headlineAccent: 'Engineering Tradecraft.',
  subheadline:
    'Deep-dive research and custom offensive tooling across Ring 0 kernel callbacks, in-memory execution, Active Directory authentication, and automated vulnerability validation—built from first principles.',
  specialization: 'Red Teaming & Offensive Security',
  philosophy:
    'Understand how systems operate under the hood, map their trust boundaries, investigate how those boundaries fail, and engineer tools to test and observe them.',
  links: {
    github: 'https://github.com/Nimesh-Nakum',
    linkedin: 'https://www.linkedin.com/in/nimesh-nakum/',
    medium: 'https://medium.com/@nimeshnakum3',
  },
} as const;

export const NAV_LINKS = [
  { label: 'Home', href: '/' },
  { label: 'Blog', href: '/blog/' },
  { label: 'Playbook', href: '/playbook/' },
  { label: 'Research', href: '/research/' },
  { label: 'Projects', href: '/projects/' },
  { label: 'Labs', href: '/labs/' },
  { label: 'About', href: '/about/' },
  { label: 'Contact', href: '/contact/' },
] as const;

export const TECHNICAL_INTERESTS = [
  {
    title: 'Windows Internals',
    code: 'WIN_INT',
    summary:
      'User-mode vs. native API call chains, PE loading, EPROCESS/PEB structures, handles, and memory injection mechanics.',
  },
  {
    title: 'Active Directory Security',
    code: 'AD_SEC',
    summary:
      'Kerberos ticket flows, NTLM challenge-response mechanics, directory service discovery, and enterprise attack-path analysis.',
  },
  {
    title: 'Endpoint Security & EDR Architecture',
    code: 'EDR_TELEM',
    summary:
      'User-mode ntdll inline hooking, kernel process/thread/image callbacks, minifilters, and structural detection invariants.',
  },
  {
    title: 'Offensive Tool Development',
    code: 'SEC_TOOLING',
    summary:
      'Modular Python, C, and Bash offensive tooling combining automated discovery, execution validation, and structured reporting.',
  },
  {
    title: 'Vulnerability Research',
    code: 'VULN_RES',
    summary:
      'Context-aware web vulnerability analysis, reflection classification, CSP parsing, DOM source-to-sink tracing, and PoC triage.',
  },
  {
    title: 'Security Automation',
    code: 'SEC_AUTO',
    summary:
      'Tag-driven conditional reconnaissance orchestration, adaptive WAF throttling, checkpointing, and SIEM event normalization.',
  },
  {
    title: 'Adversary Simulation Labs',
    code: 'RED_LABS',
    summary:
      'Isolated Windows 10/11 kernel debugging VMs, Kali execution sandboxes, and domain authentication testbeds.',
  },
  {
    title: 'Linux & Network Infrastructure',
    code: 'INFRA_NET',
    summary:
      'Kali/Ubuntu operator environments, HTTP/DNS/TCP-level analysis, isolated lab routing, and cloud security foundations.',
  },
] as const;

export const RESEARCH_CATEGORIES = [
  'Windows Internals',
  'Endpoint Security and EDR',
  'Active Directory Security',
  'Red Teaming',
  'Vulnerability Research',
  'Security Engineering',
] as const;

export const PROJECT_CATEGORIES = [
  'Security Tools',
  'Offensive Security',
  'Windows Security',
  'Infrastructure',
  'Research',
] as const;

export function withBase(path: string): string {
  if (!path) return path;
  if (/^(https?:|mailto:|tel:|#)/.test(path)) return path;
  const base = import.meta.env.BASE_URL.replace(/\/$/, '');
  const normalized = path.startsWith('/') ? path : `/${path}`;
  if (base && (normalized === base || normalized.startsWith(`${base}/`))) {
    return normalized;
  }
  return `${base}${normalized}`;
}

export function estimateReadingTime(markdown: string): string {
  const clean = markdown
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`[^`]*`/g, ' ')
    .replace(/[#>*_\-\[\]()]/g, ' ');
  const words = clean.trim().split(/\s+/).filter(Boolean).length;
  const minutes = Math.max(1, Math.round(words / 210));
  return `${minutes} min read`;
}
