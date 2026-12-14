import adapter from '@sveltejs/adapter-static';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

/** @type {import('@sveltejs/kit').Config} */
const config = {
  preprocess: vitePreprocess(),
  kit: {
    version: { name: 'alcatraz' },
    adapter: adapter({
      pages: '../internal/ui/dist',
      assets: '../internal/ui/dist',
      fallback: 'index.html',
      strict: false,
    }),
  },
};

export default config;
