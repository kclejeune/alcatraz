import { defineConfig } from "astro/config";
import tailwindcss from "@tailwindcss/vite";
import nimbus, {
  defineConfig as defineNimbusConfig,
} from "@cloudflare/nimbus-docs";
import { tableScroll } from "@cloudflare/nimbus-docs/markdown";

const nimbusConfig = defineNimbusConfig({
  site: "https://alcatraz.kclj.io",
  title: "Alcatraz",
  description:
    "Single-direction userspace overlay proxy for Tailscale, Headscale, WireGuard, and NetBird.",
  locale: "en",
  github: "https://github.com/kclejeune/alcatraz",
  editPattern: "https://github.com/kclejeune/alcatraz/edit/main/website/{path}",
  sidebar: {
    indexDisplay: "overview-leaf",
    items: [
      {
        label: "Getting Started",
        items: [
          { label: "Overview", slug: "index" },
          { label: "Architecture & Isolation", slug: "architecture" },
        ],
      },
      {
        label: "Reference",
        items: [
          { label: "Configuration (v1alpha1)", slug: "configuration" },
          { label: "Deployment Targets", slug: "deployment" },
          { label: "Security & Threat Model", slug: "security" },
        ],
      },
    ],
  },
});

export default defineConfig({
  output: "static",
  vite: {
    plugins: [tailwindcss()],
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
        hastPlugins: [tableScroll()],
        features: { headingAttributes: true },
      },
    }),
  ],
});
