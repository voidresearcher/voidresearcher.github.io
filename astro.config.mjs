// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import mdx from '@astrojs/mdx';
import sitemap from '@astrojs/sitemap';
import expressiveCode from 'astro-expressive-code';

const BASE_PATH = '/';

/** Prefix root-relative links and images inside Markdown/MDX with Astro's base path. */
function remarkPrefixBase() {
  if (!BASE_PATH || BASE_PATH === '/') {
    return () => {};
  }
  /** @param {any} node */
  const visit = (node) => {
    if ((node.type === 'link' || node.type === 'image') && typeof node.url === 'string') {
      if (
        node.url.startsWith('/') &&
        !node.url.startsWith('//') &&
        !node.url.startsWith(`${BASE_PATH}/`) &&
        node.url !== BASE_PATH
      ) {
        node.url = `${BASE_PATH}${node.url}`;
      }
    }
    if (Array.isArray(node.children)) {
      for (const child of node.children) visit(child);
    }
  };
  return (/** @type {any} */ tree) => visit(tree);
}

export default defineConfig({
  site: 'https://voidresearcher.github.io',
  base: BASE_PATH,
  output: 'static',
  trailingSlash: 'always',
  vite: {
    // @ts-expect-error - @tailwindcss/vite resolves its own Vite type copy
    plugins: [tailwindcss()],
  },
  integrations: [
    expressiveCode({
      themes: ['github-dark', 'github-light'],
      useDarkModeMediaQuery: false,
      themeCssSelector: (theme) =>
        theme.type === 'light' ? '[data-theme="light"]' : ':root',
      styleOverrides: {
        borderColor: 'var(--border)',
        borderRadius: '2px',
        codeFontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
        codeFontSize: '0.875rem',
        codeLineHeight: '1.65',
        codePaddingBlock: '1rem',
        codePaddingInline: '1.25rem',
        codeBackground: 'var(--code-bg)',
        frames: {
          frameBoxShadowCssValue: 'none',
          editorActiveTabBackground: 'var(--code-bg)',
          editorActiveTabForeground: 'var(--text-primary)',
          editorBackground: 'var(--code-bg)',
          editorTabBarBackground: 'var(--surface-raised)',
          editorTabBarBorderBottomColor: 'var(--border)',
          terminalBackground: 'var(--code-bg)',
          terminalTitlebarBackground: 'var(--surface-raised)',
          terminalTitlebarBorderBottomColor: 'var(--border)',
          inlineButtonBackground: 'var(--surface-raised)',
          inlineButtonForeground: 'var(--text-secondary)',
          inlineButtonBorder: 'var(--border)',
          tooltipSuccessBackground: 'var(--surface-raised)',
          tooltipSuccessForeground: 'var(--text-primary)',
        },
      },
    }),
    mdx(),
    sitemap(),
  ],
  markdown: {
    remarkPlugins: [remarkPrefixBase],
    shikiConfig: {
      themes: {
        dark: 'github-dark',
        light: 'github-light',
      },
    },
  },
});
