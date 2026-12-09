import { defineCollection } from "astro:content";
import { z } from "astro/zod";
import {
  docsCollection,
  partialsCollection,
  withNimbusMarkdown,
} from "@cloudflare/nimbus-docs/content";
import { docsLoader } from "./lib/docs-loader.ts";

const { schema } = docsCollection({
  schemaFields: {
    audience: z.literal("human").optional(),
  },
});

export const collections = {
  docs: defineCollection({
    loader: withNimbusMarkdown(docsLoader()),
    schema,
  }),
  partials: defineCollection(partialsCollection()),
};
