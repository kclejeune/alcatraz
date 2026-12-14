import { defineConfig } from "astro/config";
import tailwindcss from "@tailwindcss/vite";
import nimbus, {
  defineConfig as defineNimbusConfig,
} from "@cloudflare/nimbus-docs";
import { tableScroll } from "@cloudflare/nimbus-docs/markdown";
import { mermaidFence } from "./src/lib/mermaid-fence.ts";
import { sidebarItems } from "./src/lib/docs-manifest.ts";

const nimbusConfig = defineNimbusConfig({
  site: "https://alcatraz.kclj.io",
  title: "Alcatraz",
  description:
    "Reach selected services on Tailscale, Headscale, WireGuard and NetBird without joining application hosts to partner networks.",
  locale: "en",
  github: "https://github.com/kclejeune/alcatraz",
  socialImageAlt:
    "Alcatraz: single-direction userspace overlay proxy for Tailscale, Headscale, WireGuard, and NetBird",
  editPattern: "https://github.com/kclejeune/alcatraz/edit/main/website/{path}",
  sidebar: {
    items: sidebarItems(),
  },
});

export default defineConfig({
  // nimbus:adapter
  output: "static",
  vite: {
    plugins: [tailwindcss()],
    build: { chunkSizeWarningLimit: 700 },
  },
  markdown: {
    syntaxHighlight: { type: "shiki", excludeLangs: ["mermaid"] },
  },
  prefetch: {
    prefetchAll: true,
    defaultStrategy: "hover",
  },
  integrations: [
    nimbus(nimbusConfig, {
      rules: {
        "nimbus/frontmatter-shape": "error",
        "nimbus/internal-link": "error",
        "nimbus/single-h1": "error",
        "nimbus/heading-hierarchy": "error",
        "nimbus/description-required": "error",
        "nimbus/code-block-lang": "error",
      },
      markdown: {
        hastPlugins: [mermaidFence(), tableScroll()],
        features: { headingAttributes: true },
      },
    }),
  ],
});
