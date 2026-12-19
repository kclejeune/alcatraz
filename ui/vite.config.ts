import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

const target = process.env.ALCATRAZ_API ?? 'http://127.0.0.1:9099';

export default defineConfig({
  plugins: [
    tailwindcss(),
    sveltekit({
      preprocess: vitePreprocess(),
      alias: { $lib: 'src/lib' },
      version: { name: 'alcatraz' },
      adapter: adapter({
        pages: '../internal/ui/dist',
        assets: '../internal/ui/dist',
        fallback: 'index.html',
        strict: false,
      }),
    }),
  ],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target,
        changeOrigin: true,
      },
    },
  },
});
