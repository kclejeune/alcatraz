import type { AuditEvent, FleetCellSummary, TrustedHeaderProfile } from "./api";

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** Shorten `s` to at most `max` characters, ending in an ellipsis when cut. */
export function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Split a comma-separated form value into trimmed, non-empty entries. */
export function splitList(s: string): string[] {
  return s
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}

/** Case-insensitive substring match of an already-lowercased `q` against any field. */
export function matchesQuery(q: string, ...fields: (string | number | undefined)[]): boolean {
  return fields.some((f) => f !== undefined && String(f).toLowerCase().includes(q));
}

export function auditOk(ev: AuditEvent): boolean {
  if (ev.closeReason === "aborted") return false;
  if (ev.status) return ev.status < 400;
  return ev.closeReason === "ok" || ev.closeReason === "closed";
}

export type RouteHealth = "disabled" | "down" | "up" | "unknown";

export function auditLabel(ev: AuditEvent): string {
  if (!ev.action) return ev.route;
  const action = ev.action.replace("{name}", ev.route);
  const target = ev.route && !ev.action.includes("{name}") ? ` · ${ev.route}` : "";
  return `${action}${target} · generation ${ev.generation ?? 0}`;
}

export function routeHealth(r: { enabled: boolean; reachable?: boolean }): RouteHealth {
  if (!r.enabled) return "disabled";
  if (r.reachable === false) return "down";
  return r.reachable === true ? "up" : "unknown";
}

export function fleetRouteCounts(cells: FleetCellSummary[]) {
  const configured = cells.filter((c) => c.configOnly);
  const live = cells.filter((c) => !c.configOnly);
  const total = (items: FleetCellSummary[]) => items.reduce((n, c) => n + c.routesTotal, 0);
  return {
    active: live.reduce((n, c) => n + c.routesActive, 0),
    liveTotal: total(live),
    configured: configured.reduce((n, c) => n + (c.routesConfigured ?? 0), 0),
    configuredTotal: total(configured),
    mixed: live.length > 0 && configured.length > 0,
    configOnly: live.length === 0 && configured.length > 0,
  };
}

const MUTED_BG = "bg-slate-300 dark:bg-zinc-600";
const MUTED_FILL = "fill-slate-300 dark:fill-zinc-600";

/** Status-dot colours (HTML `bg-` and SVG `fill-`) and tooltip per health state. */
export const HEALTH_STYLE: Record<RouteHealth, { bg: string; fill: string; label: string }> = {
  disabled: { bg: MUTED_BG, fill: MUTED_FILL, label: "Disabled" },
  down: { bg: "bg-red-500", fill: "fill-red-500", label: "Upstream unreachable" },
  up: { bg: "bg-emerald-500", fill: "fill-emerald-500", label: "Upstream reachable" },
  unknown: { bg: MUTED_BG, fill: MUTED_FILL, label: "Reachability unknown" },
};

/**
 * Group items by source CIDR (items without CIDRs fall under `fallback`),
 * listing the member names that reference each CIDR.
 */
export function groupByCidr<T extends { name: string; sourceCidrs?: string[] }>(
  items: T[],
  fallback: string,
): { cidr: string; members: string[] }[] {
  const map = new Map<string, { cidr: string; members: string[] }>();
  for (const item of items) {
    for (const cidr of item.sourceCidrs?.length ? item.sourceCidrs : [fallback]) {
      let entry = map.get(cidr);
      if (!entry) map.set(cidr, (entry = { cidr, members: [] }));
      if (!entry.members.includes(item.name)) entry.members.push(item.name);
    }
  }
  return Array.from(map.values());
}

/**
 * Keydown handler that runs `fn` on Enter/Space, for non-button elements with
 * role="button". Keys pressed inside a nested `skipInside` element (e.g. an
 * inner toggle or link) are left alone so that control handles them.
 */
export function onActivateKey(fn: () => void, skipInside?: string) {
  return (e: KeyboardEvent) => {
    if (skipInside && (e.target as HTMLElement)?.closest(skipInside)) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fn();
    }
  };
}

/** Vertical center of row `index` when `count` rows of height `rowH` are centered in `totalH`. */
export function nodeY(index: number, count: number, totalH: number, rowH: number): number {
  if (count <= 1) return totalH / 2;
  return (totalH - (count - 1) * rowH) / 2 + index * rowH;
}

/** Horizontal S-curve SVG path between two points. */
export function bezier(x1: number, y1: number, x2: number, y2: number): string {
  const mx = (x1 + x2) / 2;
  return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
}

/** Stable unique key for a fleet cell across namespaces. */
export function cellKey(c: { name: string; namespace?: string }): string {
  return c.namespace ? `${c.namespace}/${c.name}` : c.name;
}

/** Returns raw only if it parses as an absolute http:// or https:// URL. */
export function safeExternalURL(raw?: string): string | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : null;
  } catch {
    return null;
  }
}

export interface NewRouteAuthForm {
  protocol: string;
  authMode: "" | "trustedHeader" | "oidc" | "none";
  confirmUnauthenticated: boolean;
  trustedHeader?: TrustedHeaderProfile;
  oidcClientRef: string;
  oidcAllowedEmails: string;
  oidcAllowedDomains: string;
  oidcAllowedGroups: string;
}

/** Auth fields for a new route, with no mode preselected. */
export function newRouteAuthForm(): Omit<NewRouteAuthForm, "protocol"> {
  return {
    authMode: "",
    confirmUnauthenticated: false,
    oidcClientRef: "",
    oidcAllowedEmails: "",
    oidcAllowedDomains: "",
    oidcAllowedGroups: "",
  };
}

export function isL7Protocol(protocol: string): boolean {
  return protocol === "http" || protocol === "https" || protocol === "grpc";
}

/**
 * Validates and builds the `auth` payload for a newly created dynamic route.
 * Never defaults silently to unauthenticated `none` mode.
 */
export function buildNewRouteAuth(form: NewRouteAuthForm) {
  if (!form.authMode) {
    throw new Error("Select an inbound authentication mode before saving.");
  }
  if (form.authMode === "trustedHeader") {
    if (!isL7Protocol(form.protocol)) {
      throw new Error("Trusted header authentication is only supported on HTTP or gRPC routes.");
    }
    if (!form.trustedHeader) {
      throw new Error("A trusted header profile must be configured by the operator.");
    }
    return { inbound: { mode: "trustedHeader", trustedHeader: form.trustedHeader } };
  }
  if (form.authMode === "oidc") {
    if (form.protocol !== "http" && form.protocol !== "https") {
      throw new Error("OIDC authentication is only supported on HTTP or HTTPS routes.");
    }
    const clientRef = form.oidcClientRef.trim();
    if (!clientRef) {
      throw new Error("Select an instance-level OIDC client.");
    }
    const allowedEmails = splitList(form.oidcAllowedEmails);
    const allowedDomains = splitList(form.oidcAllowedDomains);
    const allowedGroups = splitList(form.oidcAllowedGroups);
    return {
      inbound: {
        mode: "oidc",
        oidc: {
          clientRef,
          ...(allowedEmails.length > 0 ? { allowedEmails } : {}),
          ...(allowedDomains.length > 0 ? { allowedDomains } : {}),
          ...(allowedGroups.length > 0 ? { allowedGroups } : {}),
        },
      },
    };
  }
  if (form.authMode === "none") {
    if (!form.confirmUnauthenticated) {
      throw new Error(
        'Explicitly confirm unauthenticated access before creating a route with auth mode "none".',
      );
    }
    return { inbound: { mode: "none", allowUnauthenticated: true } };
  }
  throw new Error(`Unsupported authentication mode: ${form.authMode}`);
}
