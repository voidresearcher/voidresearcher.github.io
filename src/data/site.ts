export const SITE = {
  name: 'Nimesh Nakum',
  handle: 'Nimesh-Nakum',
  title: 'Nimesh Nakum — Red Teaming & Security Research',
  shortTitle: 'Nimesh Nakum',
  description:
    'Offensive security tooling, Windows internals research, Active Directory authentication mechanics, and hands-on kernel telemetry labs by Nimesh Nakum.',
  url: 'https://nimesh-nakum.github.io',
  headline: 'Understanding Systems. Breaking Assumptions.',
  subheadline:
    'I explore offensive security, build security tooling, investigate Windows internals, and document the technical details behind my research.',
  specialization: 'Red Teaming & Offensive Security',
  academic: {
    degree: 'B.E. Computer Engineering',
    institution: 'L.D. College of Engineering',
    university: 'Gujarat Technological University',
    period: '2023–2027',
  },
  philosophy:
    'Understand how systems work internally, understand their security boundaries, investigate how they can fail, and build tools and methods to analyze them.',
  links: {
    github: 'https://github.com/Nimesh-Nakum',
    linkedin: 'https://www.linkedin.com/in/nimesh-nakum/',
    medium: 'https://medium.com/@nimeshnakum3',
  },
} as const;

export const NAV_LINKS = [
  { label: 'Home', href: '/' },
  { label: 'About', href: '/about/' },
  { label: 'Projects', href: '/projects/' },
  { label: 'Research', href: '/research/' },
  { label: 'Blog', href: '/blog/' },
  { label: 'Labs', href: '/labs/' },
  { label: 'Skills', href: '/skills/' },
  { label: 'Contact', href: '/contact/' },
] as const;

export const TECHNICAL_INTERESTS = [
  {
    title: 'Windows Internals',
    code: 'WIN_INT',
    summary:
      'User-mode vs. native API boundaries, PE loading, process structures (EPROCESS/PEB), handles, and memory injection mechanics.',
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
      'User-mode API hooking in ntdll.dll, kernel process/thread/image callbacks, minifilters, and structural detection invariants.',
  },
  {
    title: 'Security Tool Development',
    code: 'SEC_TOOLING',
    summary:
      'Modular Python, Bash, and PowerShell offensive pipelines combining automated discovery, validation, and structured reporting.',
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
    title: 'Containerization & Kubernetes',
    code: 'K8S_DOCKER',
    summary:
      'Hardened Dockerized Kali tool execution environments, memory/resource limits, and Kubernetes cluster security studies.',
  },
  {
    title: 'Linux, Networking & Cloud',
    code: 'INFRA_NET',
    summary:
      'Kali/Ubuntu operator environments, HTTP/DNS/TCP-level analysis, isolated lab networking, and cloud security foundations.',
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

export function estimateReadingTime(markdown: string): string {
  const clean = markdown
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`[^`]*`/g, ' ')
    .replace(/[#>*_\-\[\]()]/g, ' ');
  const words = clean.trim().split(/\s+/).filter(Boolean).length;
  const minutes = Math.max(1, Math.round(words / 210));
  return `${minutes} min read`;
}
