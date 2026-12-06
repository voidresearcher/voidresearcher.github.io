# Nimesh Nakum — Red Teaming & Security Research Portfolio

Production static portfolio and technical knowledge base for **Nimesh Nakum** (`https://nimesh-nakum.github.io`), built with **Astro**, **Tailwind CSS v4**, **TypeScript**, and **Expressive Code**.

## Features

- **Verified Project Showcases**: Deep technical pages for **SWATH**, **ReflexionX**, **Windows Kernel Internals Lab**, **Rename-Files**, and the **WinTrace** research concept—audited directly against source repositories.
- **Security Research Hub**: Organized across 6 tracks (*Windows Internals*, *Endpoint Security and EDR*, *Active Directory Security*, *Red Teaming*, *Vulnerability Research*, *Security Engineering*).
- **Technical Write-ups & Blog**: Markdown/MDX support with instant search, category & tag filtering, Table of Contents with active heading highlight, syntax-highlighted code blocks with copy buttons, reading time estimates, and Medium cross-links.
- **Labs & Evidence-Backed Skills**: Isolated VM/Docker lab topologies separated clearly into verified repos, forked study references, and conceptual architectures.
- **SEO & Static Ready**: Open Graph metadata, JSON-LD structured data, `/rss.xml`, `/robots.txt`, `/sitemap-index.xml`, custom `/404.html`, and `prefers-reduced-motion` accessibility.

## Project Structure

```text
├── .github/workflows/deploy.yml   # GitHub Pages CI/CD workflow
├── public/images/                 # Verified local technical diagrams
├── src/
│   ├── components/                # Reusable Astro UI components
│   ├── content/
│   │   ├── blog/                  # Technical write-ups (Markdown/MDX)
│   │   ├── projects/              # Project architecture dossiers
│   │   └── research/              # Research domain briefs
│   ├── data/                      # Site metadata, labs, and verified skills
│   ├── layouts/                   # Base & Article layouts
│   ├── pages/                     # Route pages + RSS + robots.txt + 404
│   ├── styles/global.css          # Tailwind v4 + cybersecurity research theme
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

## Publishing New Content

Add a new `.md` or `.mdx` file to:
- `src/content/blog/` for write-ups (automatically included in search, tags, RSS, and sitemap)
- `src/content/projects/` for new tools or labs
- `src/content/research/` for research notes

## Deploying to GitHub Pages (`Nimesh-Nakum.github.io`)

1. Push this repository to the `main` branch of `https://github.com/Nimesh-Nakum/Nimesh-Nakum.github.io`.
2. In the GitHub repository settings, go to **Settings → Pages** and set **Source** to **GitHub Actions**.
3. The included workflow (`.github/workflows/deploy.yml`) automatically installs dependencies, runs `npm run check`, builds `./dist`, and deploys to `https://nimesh-nakum.github.io/`.
