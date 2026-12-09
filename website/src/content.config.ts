import { defineCollection } from "astro:content";
import { glob } from "astro/loaders";
import { docsCollection, withNimbusMarkdown } from "@cloudflare/nimbus-docs/content";

const { schema } = docsCollection();

export const collections = {
  docs: defineCollection({
    loader: withNimbusMarkdown(glob({ pattern: "**/*.{md,mdx}", base: "./src/content/docs" })),
    schema,
  }),
};
