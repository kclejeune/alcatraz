import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import type { APIRoute } from "astro";

const directory = resolve("../docs/images/ui");
export const prerender = true;

export async function getStaticPaths() {
  return (await readdir(directory))
    .filter((image) => image.endsWith(".png"))
    .map((image) => ({ params: { image }, props: { image } }));
}

export const GET: APIRoute = async ({ props }) =>
  new Response(new Uint8Array(await readFile(resolve(directory, props.image))), {
    headers: { "Content-Type": "image/png" },
  });
