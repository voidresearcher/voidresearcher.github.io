import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { withBase } from '../data/site';
import { LAB_ENVIRONMENTS } from '../data/labs';

export const GET: APIRoute = async () => {
  const [blog, playbook, projects, research, labs] = await Promise.all([
    getCollection('blog'),
    getCollection('playbook'),
    getCollection('projects'),
    getCollection('research'),
    getCollection('labs'),
  ]);

  const items = [
    ...playbook
      .sort((a, b) => a.data.chapter - b.data.chapter)
      .map((c) => ({
        type: 'Playbook',
        title: `Ch. ${String(c.data.chapter).padStart(2, '0')} — ${c.data.title}`,
        description: c.data.description,
        url: withBase(`/playbook/${c.id}/`),
        keywords: [c.data.phase, ...c.data.tags].join(' '),
      })),
    ...blog.map((p) => ({
      type: 'Article',
      title: p.data.title,
      description: p.data.description,
      url: withBase(`/blog/${p.id}/`),
      keywords: [p.data.category, ...p.data.tags].join(' '),
    })),
    ...projects.map((p) => ({
      type: 'Project',
      title: p.data.title,
      description: p.data.description,
      url: withBase(`/projects/${p.id}/`),
      keywords: [...p.data.categories, ...p.data.technologies, ...p.data.tags].join(' '),
    })),
    ...research.map((r) => ({
      type: 'Research',
      title: r.data.title,
      description: r.data.description,
      url: withBase(`/research/${r.id}/`),
      keywords: [r.data.category, ...r.data.tags].join(' '),
    })),
    ...labs.map((l) => ({
      type: 'Lab',
      title: l.data.title,
      description: l.data.description,
      url: withBase(`/labs/${l.id}/`),
      keywords: [l.data.platform, l.data.os, l.data.category, ...l.data.tags].join(' '),
    })),
    ...LAB_ENVIRONMENTS.map((l) => ({
      type: 'Lab',
      title: l.title,
      description: l.summary,
      url: withBase('/labs/'),
      keywords: [l.category, ...l.tools].join(' '),
    })),
  ];

  return new Response(JSON.stringify(items), {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
};
