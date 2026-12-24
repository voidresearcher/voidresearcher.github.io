# Nimesh Nakum — Offensive Security Research & Projects

Static security research blog and offensive tooling archive for **Nimesh Nakum** (`https://voidresearcher.github.io/`), built with **Astro**, **Tailwind CSS v4**, **TypeScript**, and **Expressive Code**.

## Features

- **Technical Research Blog**: 13 long-form write-ups on Windows Internals, Reflective DLL Injection, BYOVD, Process Hollowing, LSASS, APC Injection, Kerberoasting/AS-REP Roasting, and Active Directory authentication with search, category filtering, reading progress, sticky Table of Contents, and copyable dual-theme code blocks.
- **Offensive Security Playbook**: Complete 17-chapter structured curriculum covering scoping and reconnaissance, service and web exploitation, privilege escalation, credentials, pivoting, Active Directory, EDR evasion, persistence/C2, phishing/social engineering, cloud and container red teaming, engagement management/reporting/purple teaming, wireless/physical/hardware testing, and vulnerability research/fuzzing.
- **Labs & Walkthroughs**: 6 practical HTB/Active Directory lab walkthroughs paired with isolated VM/Docker lab topologies.
- **Interactive Blueprint Diagram Plates**: Drafting dot-grid canvas with sage-tinted box/arrow glyphs, `Copy` button, and full-screen Lightbox viewer (`Expand` / `Esc`) for ASCII diagrams, topologies, and technical figures.
- **Offensive Tooling & Research Briefs**: Architectural dossiers for **SWATH**, **ReflexionX**, **Windows Kernel Internals Lab**, and the **WinTrace** research track.
- **Dual Theme & Quick-Jump Search (`Ctrl+K`)**: Warm mineral-charcoal dark default + warm mineral-paper light mode, instant keyboard navigation across all content.
- **SEO & Static Ready**: Open Graph metadata, JSON-LD structured data, `/rss.xml`, `/robots.txt`, `/sitemap-index.xml`, custom `/404.html`, and `prefers-reduced-motion` accessibility.

## Project Structure

```text
├── .github/workflows/deploy.yml   # GitHub Pages CI/CD workflow
├── public/images/                 # Verified local technical diagrams
├── src/
│   ├── components/                # Reusable Astro UI components
│   ├── content/
│   │   ├── blog/                  # Technical write-ups (Markdown/MDX)
│   │   ├── playbook/              # 17-chapter offensive security curriculum
│   │   ├── labs/                  # 6 HTB / Active Directory walkthroughs
│   │   ├── projects/              # Tool & lab architecture dossiers
│   │   └── research/              # Research domain briefs
│   ├── data/                      # Site metadata and lab topologies
│   ├── layouts/                   # Base & Article layouts
│   ├── pages/                     # Route pages + RSS + robots.txt + 404
│   ├── styles/global.css          # Tailwind v4 + reading typography system
│   └── content.config.ts          # Zod schemas for Astro content collections
├── astro.config.mjs
├── package.json
└── tsconfig.json
```

## Local Development

```bash
# Install dependencies
npm install

# Start local development server
npm run dev

# Run Astro type & content validation
npm run check

# Build production static site to ./dist
npm run build

# Preview production build locally
npm run preview
```

## Deploying to GitHub Pages (`voidresearcher.github.io`)

1. Push this repository to the `main` branch of `https://github.com/voidresearcher/voidsesearch`.
2. In the GitHub repository settings, go to **Settings → Pages** and set **Source** to **GitHub Actions**.
3. The included workflow (`.github/workflows/deploy.yml`) automatically installs dependencies, runs `npm run check`, builds `./dist`, and deploys to `https://voidresearcher.github.io/`.
