import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';

const projects = defineCollection({
  loader: glob({ base: './src/content/projects', pattern: '**/*.{md,mdx}' }),
  schema: z.object({
    title: z.string(),
    subtitle: z.string().optional(),
    description: z.string(),
    pubDate: z.coerce.date(),
    updatedDate: z.coerce.date().optional(),
    status: z.enum(['active', 'completed', 'research-concept', 'reference', 'archived']).default('active'),
    categories: z.array(
      z.enum([
        'Security Tools',
        'Offensive Security',
        'Windows Security',
        'Infrastructure',
        'Research',
      ])
    ),
    technologies: z.array(z.string()).default([]),
    tags: z.array(z.string()).default([]),
    github: z.string().default(''),
    ownership: z.string().default('Original Repository'),
    featured: z.boolean().default(false),
    order: z.number().default(10),
    diagramImage: z.string().optional(),
    verificationNote: z.string().optional(),
  }),
});

const research = defineCollection({
  loader: glob({ base: './src/content/research', pattern: '**/*.{md,mdx}' }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    pubDate: z.coerce.date(),
    category: z.enum([
      'Windows Internals',
      'Endpoint Security and EDR',
      'Active Directory Security',
      'Red Teaming',
      'Vulnerability Research',
      'Security Engineering',
    ]),
    status: z.enum(['published', 'lab-verified', 'ongoing-study']).default('published'),
    tags: z.array(z.string()).default([]),
    relatedRepo: z.string().optional(),
    relatedArticle: z.string().optional(),
    order: z.number().default(10),
  }),
});

const blog = defineCollection({
  loader: glob({ base: './src/content/blog', pattern: '**/*.{md,mdx}' }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    pubDate: z.coerce.date(),
    updatedDate: z.coerce.date().optional(),
    category: z.string(),
    series: z.string().optional(),
    part: z.number().optional(),
    difficulty: z.enum(['beginner', 'intermediate', 'advanced']).default('intermediate'),
    tags: z.array(z.string()).default([]),
    mediumUrl: z.string().optional(),
    coverImage: z.string().optional(),
    featured: z.boolean().default(false),
    order: z.number().default(10),
  }),
});

const playbook = defineCollection({
  loader: glob({ base: './src/content/playbook', pattern: '**/*.{md,mdx}' }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    pubDate: z.coerce.date().default(() => new Date('2026-12-19')),
    chapter: z.number(),
    phase: z.string(),
    difficulty: z.enum(['foundational', 'intermediate', 'advanced']).default('intermediate'),
    tags: z.array(z.string()).default([]),
    relatedLinks: z
      .array(z.object({ label: z.string(), href: z.string() }))
      .default([]),
    order: z.number(),
  }),
});

const labs = defineCollection({
  loader: glob({ base: './src/content/labs', pattern: '**/*.{md,mdx}' }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    pubDate: z.coerce.date().default(() => new Date('2026-08-01')),
    platform: z.string().default('Hack The Box'),
    os: z.string().default('Linux'),
    difficulty: z.string().default('Medium'),
    category: z.string().default('Active Directory'),
    tags: z.array(z.string()).default([]),
    order: z.number().default(10),
  }),
});

export const collections = {
  projects,
  research,
  blog,
  playbook,
  labs,
};
