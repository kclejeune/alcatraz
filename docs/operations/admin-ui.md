# Admin UI

Alcatraz includes an optional SvelteKit Admin UI embedded directly in the `cell` binary. It is
disabled by default (`spec.ui.mode: off`), binds on its own CIDR-allowlisted listener, and enforces
a declarative permission ceiling so the UI can never escalate beyond what the `Cell` manifest
permits.

## Permission ceilings (`spec.ui.mode`)

| Mode | Allowed actions |
| --- | --- |
| `off` | Disabled (default). No UI listener is bound. |
| `view` | Read status, visible routes and recent audit events only. |
| `toggle` | Read status, routes, and audit log; toggle existing routes on/off live. |
| `routes` | Everything in `toggle`, plus discover overlay peers (`GET /api/peers`) and add, edit (`PUT /api/routes/{name}`), or delete dynamic routes persisted to `ui-state.json`. |
| `networks` | Everything in `routes`, plus trigger live manifest and TLS certificate reloads (`POST /api/cell/reload`). |
| `admin` | Compatibility alias for `networks`. The ACL action `admin` remains shorthand for all actions. |

All mutating endpoints require the `X-Alcatraz-UI: 1` header in addition to the configured inbound
authentication (`oidc`, `mtls`, `jwt`, `trustedHeader`, `token`, `password`, or `basic`).

For UI mutations behind a TLS-terminating edge, set `spec.ui.publicOrigin` to the public
HTTPS origin for header or token authentication. Password authentication uses
`password.publicOrigin` and OIDC uses its configured redirect origin.

Set `spec.ui.allowedUpstreams` to restrict which overlay hostnames, globs, or CIDRs delegated
editors can target via the UI (and which overlay peers appear in `GET /api/peers`).

## User and group ACLs (`spec.ui.acls`)

Add `spec.ui.acls` to restrict which routes and overlay providers specific users or groups can see,
toggle, edit, delete, or reload. When `spec.ui.acls` is non-empty, access is default-deny and every
rule is intersected with the hard `spec.ui.mode` ceiling:

- **Subjects:** `users` (case-insensitive email/subject or `"*"`) and `groups` (OIDC `groups` claim
  or `trustedHeader.groupsHeader`, or `"*"`).
- **Scope:** `routes` (exact name, `"*"`, or glob like `dev-*`) and optional `providers`
  (`tailscale`, `wireguard`, `netbird`, or `"*"`, defaulting to `"*"`).
- **Actions:** `view`, `toggle`, `edit`, `delete`, `reload`, or `admin`. Hidden routes are also
  filtered out of `/api/audit`.

```yaml
spec:
  ui:
    mode: networks
    port: 9091
    sources:
      cidrs:
        - 192.168.10.0/24
    auth:
      mode: oidc
      oidc:
        issuer: https://auth.example.com
        clientID: alcatraz-ui
        clientSecretRef: { name: ui-oidc, key: client_secret }
        cookieSecretRef: { name: ui-oidc, key: cookie_secret }
        redirectURL: https://alcatraz-ui.home.arpa/_alcatraz/oidc/callback
        allowedDomains: [example.com]
    acls:
      - name: devs-staging
        subjects: { groups: [developers] }
        routes: [grafana, "dev-*"]
        providers: [tailscale]
        actions: [view, toggle]
      - name: ops-full
        subjects: { groups: [platform-ops], users: [alice@example.com] }
        routes: ["*"]
        actions: [admin]
```

## Configuration

```yaml
spec:
  ui:
    mode: routes
    port: 9091
    sources:
      cidrs:
        - 192.168.10.0/24
    tls:
      certRef: { name: ui-tls, key: tls.crt }
      keyRef: { name: ui-tls, key: tls.key }
    auth:
      mode: oidc
      oidc:
        issuer: https://auth.example.com
        clientID: alcatraz-ui
        clientSecretRef: { name: ui-oidc, key: client_secret }
        cookieSecretRef: { name: ui-oidc, key: cookie_secret }
        redirectURL: https://alcatraz-ui.home.arpa/_alcatraz/oidc/callback
        allowedDomains: [example.com]
```

## Route ownership and persistence

- **Declarative routes:** `Cell` YAML owns declared routes. Toggling a declared route in the UI
  overrides its `enabled` flag until reset; removing the route on a reload discards the override.
  Renaming a declared route behaves as removal plus creation.
- **Dynamic routes:** UI-created routes persist in `ui-state.json` under `--state-dir`. Ephemeral
  Kubernetes pods lose `ui-state.json` when replaced.
- **Network publication:** host firewall rules, published ports, Kubernetes `Service` objects,
  and `NetworkPolicy` rules are generated from declared YAML settings. A dynamic route on a new
  local port may require a separate deployment update to become reachable.
- **Promotion:** use the [`cell state` commands](../getting-started/cli.md) to export, review,
  and promote dynamic routes into YAML.

## Views

### Topology graph

The default **Topology** tab maps trusted source CIDRs through the isolated `cell` hub to each
declared overlay upstream. Solid edges indicate active routes, dashed edges indicate paused routes,
and clicking any route node opens the route inspector. On mobile screens, the graph collapses into
a vertical card stack with inline toggle switches.

![Alcatraz Admin UI topology view](../images/ui/topology-light.png#gh-light-mode-only)
![Alcatraz Admin UI topology view](../images/ui/topology-dark.png#gh-dark-mode-only)

### Route inspector drawer

Clicking a route node (or any row in the **Routes** table) opens a slide-over drawer with a live
toggle switch, upstream reachability badge and probe error, CrowdSec LAPI indicator, live
request/byte/error counters, leaf TLS certificate details (subject, issuer, expiry, SANs), allowed
source CIDRs, virtual hosts or SNI entries, recent audit events scoped to that route, and in-place
**Edit route** / **Delete route** actions for UI-managed routes.

![Alcatraz Admin UI route inspector drawer](../images/ui/route-drawer-light.png#gh-light-mode-only)
![Alcatraz Admin UI route inspector drawer](../images/ui/route-drawer-dark.png#gh-dark-mode-only)

### Routes and live toggles

The **Routes** tab lists declarative (`Cell` YAML) and dynamic (`ui-state.json`) routes with
reachability dots, live request/error counts, CrowdSec chips, and instant toggle switches. Toggling,
editing, adding, or deleting a route reconciles the cell's live listeners immediately without
restarting the overlay driver.

![Alcatraz Admin UI routes table](../images/ui/routes-light.png#gh-light-mode-only)
![Alcatraz Admin UI routes table](../images/ui/routes-dark.png#gh-dark-mode-only)

### Add and edit route modal

In `routes` mode or higher, editors can create or edit dynamic routes (`tcp`, `udp`, `http`, `grpc`,
and `tls-passthrough`) and select a target directly from discovered overlay peers (filtered by
`spec.ui.allowedUpstreams`).

![Alcatraz Admin UI add route modal](../images/ui/add-route-modal-light.png#gh-light-mode-only)
![Alcatraz Admin UI add route modal](../images/ui/add-route-modal-dark.png#gh-dark-mode-only)

### Reusable OIDC clients and delegated authentication

Declare credentials once under `spec.oidcClients`. The following fragment enables a named
client for dynamic routes and fixes the headers and trusted proxy for header authentication.
Merge these fields into an existing Cell with an authenticated UI.

```yaml
spec:
  oidcClients:
    corp:
      issuer: https://idp.example.com
      clientID: apps
      clientSecretRef: { name: corp-sso, key: client }
      cookieSecretRef: { name: corp-sso, key: cookie }
      redirectURL: https://app.example.com/app/callback
      sessionTTL: 2h
      allowedGroups: [ops, engineering]
  ui:
    dynamicOIDCClients: [corp]
    dynamicTrustedHeader:
      userHeader: Remote-User
      groupsHeader: Remote-Groups
      from: { cidrs: ["192.168.50.5/32"] }
```

Use `{ mode: oidc, oidc: { clientRef: corp } }` in `auth.inbound` or `spec.ui.auth`.
Inline OIDC remains supported for declarative configuration. A declarative override can
replace the redirect URL, scopes or TTL. Providing any allowlist replaces all three inherited
lists. The UI requires a claim allowlist for public OIDC access. Redirects require HTTPS
except on loopback. Use a dedicated callback per public origin and register it with the IdP.
On shared listeners the callback and its `/logout` suffix must belong to the protected path.

Only route editors see approved authentication profiles in `/api/status`. Both dynamic
profiles are disabled by default. Dynamic OIDC clients need a default redirect URL.
Editors inherit that URL, scopes and TTL. They may narrow a configured allowlist using
exact entries in the same category. An unrestricted client allows any authenticated user
unless the route adds restrictions. The trusted-header profile must match exactly.
Use dedicated proxy addresses (/24 or narrower for IPv4 and /64 or narrower for IPv6).
The proxy must replace incoming identity headers.

Check persisted routes before tightening these settings. Startup and reload reject incompatible
routes, including unauthenticated routes that would inherit public source CIDRs. Change or
remove those routes before removing their approval.

Routes sharing a named client and redirect URL share sessions and logout. Each request applies
the receiving route's claim restrictions and maximum lifetime. The Admin UI has an independent
session. Send a POST to `/_alcatraz/logout` or the callback path with `/logout` appended.
Cookies span ports on a host. Use separate hostnames for different trust boundaries.
Changing a named client or rotating its secrets requires restarting the Cell. Route-only
reloads preserve named-client sessions. Restarting or rebuilding an inline authenticator
invalidates its sessions. Revocation state is process-local, so replicas cannot share sessions.

### Audit log

The **Audit** tab displays recent connection and request events scoped to the caller's route ACLs,
with filters by route, HTTP status code, source IP, and authenticated identity (also available via
`GET /api/audit?route=&status=&source=&identity=&q=`).

![Alcatraz Admin UI audit log](../images/ui/audit-log-light.png#gh-light-mode-only)
![Alcatraz Admin UI audit log](../images/ui/audit-log-dark.png#gh-dark-mode-only)

## Multi-cell Fleet Dashboard

When running multiple isolated cells across different overlay networks (Tailscale, WireGuard,
NetBird), `warden` can serve a read-only **Fleet Dashboard** using the same embedded UI. Each cell
keeps its own Admin UI, ACLs, and permission ceiling; the fleet view aggregates status and routes
and links directly into each cell's UI.

### Kubernetes (`warden run --fleet-listen` / `--fleet-config`)

Pass `--fleet-listen` to `warden run` to serve the read-only Fleet Dashboard over all watched
`Cell` resources:

```bash
warden run --namespaces alcatraz-cells --fleet-listen 127.0.0.1:9090
```

Without `--fleet-config`, `--fleet-listen` only permits loopback addresses (`127.0.0.1` / `::1`)
and restricts accepted connections to loopback CIDRs. For non-loopback Fleet exposure in
Kubernetes, pass `--fleet-config` and `--fleet-secrets-dir` with explicit `sources.cidrs`, inbound
`auth`, and `tls` (or a narrowly scoped `trustedEdge.cidrs` policy).

In Kubernetes, each cell's Admin UI is published on its own dedicated internal Service
(`alcui-<cell>`, defaulting to `ClusterIP`) governed independently by `spec.ui.exposure`,
never on the cell's data-plane Service (`spec.exposure`). Set the optional
`alcatraz.kclj.io/ui-url` annotation on a `Cell` resource to enable direct **Open Cell Admin UI**
links from the fleet view.

### Security defaults for public Admin UI and dynamic routes

- **Public Admin UI exposure** (any non-private CIDR in `spec.ui.sources.cidrs` or `LoadBalancer` /
  `NodePort` in `spec.ui.exposure`) rejects `auth.mode: none` for `toggle` and higher modes,
  requires explicit `spec.ui.acls` for mutating modes and `spec.ui.allowedUpstreams` for `routes`
  and higher modes, and requires at least one of `allowedEmails`, `allowedDomains`, or
  `allowedGroups` when using OIDC.
- **Explicit dynamic route auth:** Creating a route in the Admin UI requires selecting an inbound
  authentication mode (approved `trustedHeader` for HTTP/gRPC, approved `oidc` for HTTP, or explicit `none` with confirmation). Public
  dynamic routes with `auth.inbound.mode: none` are rejected unless
  `spec.ui.allowUnauthenticatedDynamicRoutes: true` is configured.
- **Browser and CSRF hardening:** The embedded SPA uses SHA-256 script hashes (no `'unsafe-inline'`
  in `script-src`), API responses emit `Cache-Control: no-store`, and mutating endpoints enforce
  `X-Alcatraz-UI: 1` alongside Fetch Metadata (`Sec-Fetch-Site`) and `Origin` checks. Password and
  OIDC authenticators also expose `POST /_alcatraz/logout` for server-side session revocation.

### Standalone (`warden fleet --config`)

For NixOS, Docker Compose, or multi-host deployments, run `warden fleet` with a YAML config listing
each cell's Admin UI endpoint. Non-loopback bindings require `sources.cidrs`, authenticated `auth`,
and `tls` (or `trustedEdge.enabled: true` with `trustedEdge.cidrs` restricted to /24 or narrower for IPv4 and /64 or narrower for IPv6). Authenticated
cell polls disable HTTP redirects and require `https://` for off-host endpoints unless explicitly
overridden.

```yaml
listen:
  address: 127.0.0.1
  port: 9090
sources:
  cidrs: ["127.0.0.1/32"]
cells:
  - name: partner-dmz
    network: partner.ts.net
    apiURL: https://192.168.50.10:9091
    uiURL: https://partner-dmz.home.arpa:9091
    tokenRef: { name: partner-ui-token }
  - name: homelab-nb
    network: homelab.netbird.selfhosted
    apiURL: https://192.168.50.11:9091
    uiURL: https://homelab-nb.home.arpa:9091
```

![Alcatraz Fleet Topology view](../images/ui/fleet-topology-light.png#gh-light-mode-only)
![Alcatraz Fleet Topology view](../images/ui/fleet-topology-dark.png#gh-dark-mode-only)

![Alcatraz Fleet Cells table](../images/ui/fleet-cells-light.png#gh-light-mode-only)
![Alcatraz Fleet Cells table](../images/ui/fleet-cells-dark.png#gh-dark-mode-only)
