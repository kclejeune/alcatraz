/**
 * Astro content loader reading the published Markdown pages from `../docs/`.
 *
 * - Strips the leading `# Heading` from each file so Nimbus renders `title` as
 *   the sole H1 (preserving clean GitHub rendering in `docs/`).
 * - Rewrites relative `.md` links between published `docs/` files into site
 *   routes (e.g. `../deploy/homelab-nixos.md` -> `/deploy/homelab-nixos/`).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Loader, LoaderContext } from "astro/loaders";
import { ALL_PAGES, type DocPage } from "./docs-manifest.ts";

const DOCS_DIR = path.resolve(fileURLToPath(new URL("../../../docs", import.meta.url)));

type EntryData = Record<string, unknown>;

interface MarkdownEntryType {
  getEntryInfo(input: {
    contents: string;
    fileUrl: URL;
  }): Promise<{ body: string; data: EntryData }> | { body: string; data: EntryData };
  getRenderFunction?(
    config: LoaderContext["config"],
  ): Promise<
    (input: {
      id: string;
      data: EntryData;
      body: string;
      filePath: string;
      digest: string;
    }) => Promise<{ html: string; metadata?: { imagePaths?: string[] } } | undefined>
  >;
}

type InternalContext = LoaderContext & {
  entryTypes: Map<string, MarkdownEntryType>;
};

const SOURCE_TO_ROUTE = new Map<string, string>(
  ALL_PAGES.map((p) => [path.resolve(DOCS_DIR, p.source), `/${p.id}/`]),
);

function stripLeadingH1(md: string): string {
  return md.replace(/^\uFEFF?(?:\s*\n)*#\s+[^\n]+\n+/, "");
}

function rewriteLinks(md: string, sourceFile: string): string {
  const dir = path.dirname(sourceFile);
  return md.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (full, text: string, target: string) => {
    if (
      target.startsWith("http://") ||
      target.startsWith("https://") ||
      target.startsWith("mailto:") ||
      target.startsWith("#") ||
      target.startsWith("/")
    ) {
      return full;
    }
    const [rawPath, hash] = target.split("#");
    if (!rawPath) return full;
    if (
      rawPath.startsWith("../images/") ||
      rawPath.startsWith("./images/") ||
      rawPath.startsWith("images/")
    ) {
      const normalized = rawPath.replace(/^(?:\.\.\/|\.\/)+/, "/");
      return `[${text}](${normalized}${hash ? `#${hash}` : ""})`;
    }
    if (!rawPath.endsWith(".md")) return full;
    const resolved = path.resolve(dir, rawPath);
    const route = SOURCE_TO_ROUTE.get(resolved);
    if (!route) return full;
    return `[${text}](${route}${hash ? `#${hash}` : ""})`;
  });
}

export function docsLoader(): Loader {
  return {
    name: "alcatraz-docs",
    async load(context: LoaderContext) {
      const { config, parseData, generateDigest, entryTypes, store, watcher, logger } =
        context as InternalContext;
      const root = fileURLToPath(config.root);
      const entryType = entryTypes.get(".md");
      if (!entryType?.getRenderFunction) {
        throw new Error("alcatraz-docs: Astro has no Markdown entry type");
      }
      const render = await entryType.getRenderFunction(config);

      async function sync(page: DocPage): Promise<void> {
        const absPath = path.resolve(DOCS_DIR, page.source);
        const raw = fs.readFileSync(absPath, "utf8");
        const body = rewriteLinks(stripLeadingH1(raw), absPath);
        const relFilePath = path.relative(root, absPath).split(path.sep).join("/");
        const digest = generateDigest(JSON.stringify([page, body]));
        const existing = store.get(page.id);
        if (existing && existing.digest === digest && existing.filePath) {
          return;
        }

        const data: EntryData = {
          title: page.title,
          description: page.description,
          sidebar: { label: page.label },
        };
        const parsed = await parseData({ id: page.id, data, filePath: absPath });
        const rendered = await render({
          id: page.id,
          data: parsed,
          body,
          filePath: absPath,
          digest,
        });
        const fileUrl = pathToFileURL(absPath);
        await entryType!.getEntryInfo({ contents: body, fileUrl });

        store.set({
          id: page.id,
          data: parsed,
          body,
          filePath: relFilePath,
          digest,
          rendered,
        });
      }

      const listed = new Set(ALL_PAGES.map((p) => p.id));
      for (const id of store.keys()) {
        if (!listed.has(id)) store.delete(id);
      }
      for (const page of ALL_PAGES) {
        await sync(page);
      }

      if (!watcher) return;
      const byFile = new Map<string, DocPage>();
      for (const page of ALL_PAGES) {
        const absPath = path.resolve(DOCS_DIR, page.source);
        byFile.set(absPath, page);
        watcher.add(absPath);
      }
      watcher.on("change", async (changed) => {
        const page = byFile.get(path.resolve(changed));
        if (!page) return;
        try {
          await sync(page);
          logger.info(`Reloaded ${page.id}`);
        } catch (err) {
          logger.error(`Failed to reload ${page.id}: ${(err as Error).message}`);
        }
      });
    },
  };
}
