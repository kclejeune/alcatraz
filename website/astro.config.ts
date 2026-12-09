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
  socialImageAlt:
    "Alcatraz: single-direction userspace overlay proxy for Tailscale, Headscale, WireGuard, and NetBird",
  editPattern: "https://github.com/kclejeune/alcatraz/edit/main/website/{path}",
  sidebar: {
    items: [
      "index",
      "architecture",
      "configuration",
      "deployment",
      "security",
    ],
  },
});

export default defineConfig({
  // nimbus:adapter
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
