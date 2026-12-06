// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import mdx from '@astrojs/mdx';
import sitemap from '@astrojs/sitemap';
import expressiveCode from 'astro-expressive-code';

export default defineConfig({
  site: 'https://nimesh-nakum.github.io',
  output: 'static',
  trailingSlash: 'always',
  vite: {
    // @ts-expect-error - @tailwindcss/vite resolves its own Vite type copy
    plugins: [tailwindcss()],
  },
  integrations: [
    expressiveCode({
      themes: ['github-dark'],
      styleOverrides: {
        borderColor: '#263241',
        borderRadius: '0.5rem',
        codeFontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
        codeFontSize: '0.875rem',
        codeLineHeight: '1.65',
        codePaddingBlock: '1rem',
        codePaddingInline: '1.25rem',
        codeBackground: '#0D121A',
        frames: {
          frameBoxShadowCssValue: 'none',
          editorActiveTabBackground: '#111923',
          editorActiveTabForeground: '#39FF88',
          editorBackground: '#0D121A',
          editorTabBarBackground: '#080B10',
          editorTabBarBorderBottomColor: '#263241',
          terminalBackground: '#080B10',
          terminalTitlebarBackground: '#0D121A',
          terminalTitlebarBorderBottomColor: '#263241',
        },
      },
    }),
    mdx(),
    sitemap(),
  ],
  markdown: {
    shikiConfig: {
      theme: 'github-dark',
    },
  },
});
