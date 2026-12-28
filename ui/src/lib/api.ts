export type UIMode = "off" | "view" | "toggle" | "routes" | "networks" | "admin";

export interface TrustedHeaderProfile {
  userHeader: string;
  groupsHeader?: string;
  from: { cidrs: string[] };
  allowedUsers?: string[];
  allowedGroups?: string[];
}

export interface CellStatusResponse {
  mode?: "cell" | "fleet";
  expiresAt?: string;
  lastApplied?: string;
  lifecycle?: string;
  deadlineSource?: string;
  generation?: number;
  driverUp?: boolean;
  auditFailures?: number;
  cell: string;
  role: string;
  driver: string;
  uiMode: UIMode;
  up: boolean;
  nodeName: string;
  peers: number;
  user?: string;
  groups?: string[];
  aclsEnabled?: boolean;
  canCreateRoute?: boolean;
  canReload?: boolean;
  allowUnauthenticatedDynamicRoutes?: boolean;
  oidcClients?: string[];
  dynamicTrustedHeader?: TrustedHeaderProfile;
}

export interface FleetRouteBrief {
  name: string;
  protocol: string;
  port: number;
  upstream: string;
  enabled: boolean;
  authMode?: string;
  hosts?: string[];
  paths?: string[];
  crowdsec?: boolean;
  reachable?: boolean;
  probeError?: string;
}

export interface FleetCellSummary {
  phase?: string;
  configOnly?: boolean;
  routesConfigured?: number;
  name: string;
  namespace?: string;
  driver: string;
  role: string;
  overlayNetwork?: string;
  uiUrl?: string;
  up: boolean;
  nodeName?: string;
  peers: number;
  routesTotal: number;
  routesActive: number;
  reachableRoutes: number;
  unreachableRoutes: number;
  totalConns: number;
  totalErrors: number;
  sourceCidrs?: string[];
  routes?: FleetRouteBrief[];
  lastChecked: string;
  error?: string;
}

export interface FleetTotals {
  cells: number;
  cellsUp: number;
  routesActive: number;
  routesTotal: number;
  peers: number;
  totalConns: number;
  totalErrors: number;
}

export interface FleetSnapshot {
  partial?: boolean;
  mode: "fleet";
  cells: FleetCellSummary[];
  totals: FleetTotals;
  generatedAt: string;
}

export interface RouteStats {
  totalConns: number;
  bytesIn: number;
  bytesOut: number;
  errors: number;
}

export interface TLSCertInfo {
  subject?: string;
  issuer?: string;
  notAfter: string;
  dnsNames?: string[];
}

export interface PeerInfo {
  name: string;
  target?: string;
  ips: string[];
  tags?: string[];
  online: boolean;
  static?: boolean;
}

export interface RouteSummary {
  name: string;
  protocol: string;
  port: number;
  upstream: string;
  enabled: boolean;
  source: "declarative" | "ui";
  inheritedCidrs?: boolean;
  authMode?: string;
  sourceCidrs?: string[];
  hosts?: string[];
  paths?: string[];
  stripPathPrefix?: boolean;
  sni?: string[];
  tls?: boolean;
  tlsMinVersion?: string;
  acme?: boolean;
  forwardIdentity?: boolean;
  deploymentChange?: boolean;
  declaredEnabled: boolean;
  overridden: boolean;
  ratePolicy?: { requestsPerSecond: number; burst: number };
  rateLimit?: string;
  crowdsec?: boolean;
  reachable?: boolean;
  probeError?: string;
  stats?: RouteStats;
  tlsCert?: TLSCertInfo;
  canToggle?: boolean;
  canEdit?: boolean;
  canDelete?: boolean;
}

export interface AuditEvent {
  timestamp: string;
  action?: string;
  generation?: number;
  cell: string;
  route: string;
  source: string;
  proxy?: string;
  upstream: string;
  bytesIn: number;
  bytesOut: number;
  durationMs: number;
  closeReason: string;
  identity?: string;
  method?: string;
  path?: string;
  status?: number;
  traceId?: string;
}

export interface AuditFilter {
  route?: string;
  source?: string;
  identity?: string;
  status?: string;
  q?: string;
}

export interface NewRouteInput {
  name: string;
  listen: {
    port: number;
    protocol: string;
    hosts?: string[];
    paths?: string[];
    stripPathPrefix?: boolean;
    sni?: string[];
  };
  upstream: { host: string; port: number };
  sources?: { cidrs: string[] };
  auth?: {
    inbound: {
      mode: string;
      allowUnauthenticated?: boolean;
      trustedHeader?: TrustedHeaderProfile;
      oidc?: {
        clientRef: string;
        redirectURL?: string;
        allowedEmails?: string[];
        allowedDomains?: string[];
        allowedGroups?: string[];
      };
    };
  };
  limits?: { rateLimit?: { requestsPerSecond: number; burst: number } };
}

const MODE_RANK: Record<UIMode, number> = {
  off: 0,
  view: 0.5,
  toggle: 1,
  routes: 2,
  networks: 3,
  admin: 3,
};

export function hasCeiling(current: UIMode | undefined, required: UIMode): boolean {
  if (!current) return false;
  return (MODE_RANK[current] ?? 0) >= MODE_RANK[required];
}

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(`${status}: ${message}`);
    this.status = status;
  }
}

export function isAuthError(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 401 || err.status === 403);
}

/**
 * Fetch a JSON API endpoint. Mutating requests carry the X-Alcatraz-UI CSRF
 * header; `json` bodies are serialized with the matching Content-Type.
 */
async function request<T>(
  path: string,
  { method = "GET", json }: { method?: string; json?: unknown } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["X-Alcatraz-UI"] = "1";
  if (json !== undefined) headers["Content-Type"] = "application/json";
  const signal =
    typeof AbortSignal !== "undefined" && "timeout" in AbortSignal
      ? AbortSignal.timeout(8000)
      : undefined;
  const res = await fetch(path, {
    method,
    headers,
    signal,
    body: json === undefined ? undefined : JSON.stringify(json),
  });
  if (!res.ok) {
    throw new ApiError(res.status, (await res.text()).trim() || res.statusText);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

const routePath = (name: string) => `/api/routes/${encodeURIComponent(name)}`;

export const api = {
  status: () => request<CellStatusResponse>("/api/status"),
  fleet: () => request<FleetSnapshot>("/api/fleet"),
  routes: () => request<{ routes: RouteSummary[] }>("/api/routes"),
  peers: () => request<{ peers: PeerInfo[] }>("/api/peers"),
  audit: (filter: AuditFilter = {}) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(filter)) {
      if (value) params.set(key, value);
    }
    const qs = params.toString();
    return request<{ events: AuditEvent[] }>(qs ? `/api/audit?${qs}` : "/api/audit");
  },
  resetRoute: (name: string) => request<void>(`${routePath(name)}/toggle`, { method: "DELETE" }),
  toggleRoute: (name: string) =>
    request<{ route: string; enabled: boolean }>(`${routePath(name)}/toggle`, { method: "POST" }),
  addRoute: (route: NewRouteInput) =>
    request<{ route: string }>("/api/routes", { method: "POST", json: route }),
  updateRoute: (name: string, route: NewRouteInput) =>
    request<{ route: string }>(routePath(name), { method: "PUT", json: route }),
  deleteRoute: (name: string) => request<void>(routePath(name), { method: "DELETE" }),
  reloadTLS: () => request<{ reloaded: boolean }>("/api/cell/reload", { method: "POST" }),
};
