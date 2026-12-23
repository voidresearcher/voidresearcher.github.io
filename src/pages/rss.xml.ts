import rss from '@astrojs/rss';
import { getCollection } from 'astro:content';
import type { APIContext } from 'astro';
import { SITE, withBase } from '../data/site';

export async function GET(context: APIContext) {
  const blog = await getCollection('blog');
  const research = await getCollection('research');

  const items = [
    ...blog.map((post) => ({
      title: post.data.title,
      pubDate: post.data.pubDate,
      description: post.data.description,
      link: withBase(`/blog/${post.id}/`),
      categories: [post.data.category, ...post.data.tags],
    })),
    ...research.map((note) => ({
      title: `[Research] ${note.data.title}`,
      pubDate: note.data.pubDate,
      description: note.data.description,
      link: withBase(`/research/${note.id}/`),
      categories: [note.data.category, ...note.data.tags],
    })),
  ].sort((a, b) => b.pubDate.valueOf() - a.pubDate.valueOf());

  return rss({
    title: SITE.title,
    description: SITE.description,
    site: context.site ?? SITE.url,
    items,
  });
}
