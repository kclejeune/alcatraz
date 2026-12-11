export type UIMode = 'off' | 'toggle' | 'routes' | 'networks' | 'admin';

export interface CellStatusResponse {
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
}

export interface RouteSummary {
  name: string;
  protocol: string;
  port: number;
  upstream: string;
  enabled: boolean;
  source: 'declarative' | 'ui';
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
  auth?: { inbound: { mode: string; allowUnauthenticated?: boolean } };
  limits?: { rateLimit?: { requestsPerSecond: number; burst: number } };
}

const MODE_RANK: Record<UIMode, number> = {
  off: 0,
  toggle: 1,
  routes: 2,
  networks: 3,
  admin: 4,
};

export function hasCeiling(current: UIMode | undefined, required: UIMode): boolean {
  if (!current) return false;
  return (MODE_RANK[current] ?? 0) >= MODE_RANK[required];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  if (!res.ok) {
    const msg = (await res.text()).trim() || res.statusText;
    throw new Error(`${res.status}: ${msg}`);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const api = {
  status: () => request<CellStatusResponse>('/api/status'),
  routes: () => request<{ routes: RouteSummary[] }>('/api/routes'),
  peers: () => request<{ peers: PeerInfo[] }>('/api/peers'),
  audit: (filter?: AuditFilter) => {
    const params = new URLSearchParams();
    if (filter?.route) params.set('route', filter.route);
    if (filter?.source) params.set('source', filter.source);
    if (filter?.identity) params.set('identity', filter.identity);
    if (filter?.status) params.set('status', filter.status);
    if (filter?.q) params.set('q', filter.q);
    const qs = params.toString();
    return request<{ events: AuditEvent[] }>(qs ? `/api/audit?${qs}` : '/api/audit');
  },
  toggleRoute: (name: string) =>
    request<{ route: string; enabled: boolean }>(`/api/routes/${encodeURIComponent(name)}/toggle`, {
      method: 'POST',
      headers: { 'X-Alcatraz-UI': '1' },
    }),
  addRoute: (route: NewRouteInput) =>
    request<{ route: string }>('/api/routes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Alcatraz-UI': '1' },
      body: JSON.stringify(route),
    }),
  updateRoute: (name: string, route: NewRouteInput) =>
    request<{ route: string }>(`/api/routes/${encodeURIComponent(name)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'X-Alcatraz-UI': '1' },
      body: JSON.stringify(route),
    }),
  deleteRoute: (name: string) =>
    request<void>(`/api/routes/${encodeURIComponent(name)}`, {
      method: 'DELETE',
      headers: { 'X-Alcatraz-UI': '1' },
    }),
  reloadTLS: () =>
    request<{ reloaded: boolean }>('/api/cell/reload', {
      method: 'POST',
      headers: { 'X-Alcatraz-UI': '1' },
    }),
};
