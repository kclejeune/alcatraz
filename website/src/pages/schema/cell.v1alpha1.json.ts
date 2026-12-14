import schema from "../../../../schema/cell.v1alpha1.json?raw";

export const prerender = true;

export function GET() {
  return new Response(schema, {
    headers: { "Content-Type": "application/schema+json" },
  });
}
