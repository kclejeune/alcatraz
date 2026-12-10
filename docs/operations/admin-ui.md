# Admin UI

Alcatraz includes an optional SvelteKit Admin UI embedded directly in the `cell` binary. It is
disabled by default (`spec.ui.mode: off`), binds on its own CIDR-allowlisted listener, and enforces
a declarative permission ceiling so the UI can never escalate beyond what the `Cell` manifest
permits.

## Permission ceilings (`spec.ui.mode`)

| Mode | Allowed actions |
| --- | --- |
| `off` | Disabled (default). No UI listener is bound. |
| `toggle` | Read status, routes, and audit log; toggle existing routes on/off live. |
| `routes` | Everything in `toggle`, plus add or delete dynamic routes persisted to `ui-state.json`. |
| `networks` | Everything in `routes`, plus trigger live TLS certificate reloads (`POST /api/cell/reload`). |
| `admin` | Full control-plane ceiling. |

All mutating endpoints require the `X-Alcatraz-UI: 1` header in addition to the configured inbound
authentication (`oidc`, `mtls`, `jwt`, `trustedHeader`, or `token`).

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
        clientId: alcatraz-ui
        clientSecretRef: { name: ui-oidc, key: client_secret }
        cookieSecretRef: { name: ui-oidc, key: cookie_secret }
        redirectURL: https://alcatraz-ui.home.arpa/_alcatraz/oidc/callback
        allowedDomains: [example.com]
```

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
toggle switch, protocol/auth/TLS summary, allowed source CIDRs, virtual hosts or SNI entries, and
recent audit events scoped to that route.

![Alcatraz Admin UI route inspector drawer](../images/ui/route-drawer-light.png#gh-light-mode-only)
![Alcatraz Admin UI route inspector drawer](../images/ui/route-drawer-dark.png#gh-dark-mode-only)

### Routes and live toggles

The **Routes** tab lists declarative (`Cell` YAML) and dynamic (`ui-state.json`) routes with
instant toggle switches. Toggling a route or adding/deleting a dynamic route reconciles the cell's
live listeners immediately without restarting the overlay driver.

![Alcatraz Admin UI routes table](../images/ui/routes-light.png#gh-light-mode-only)
![Alcatraz Admin UI routes table](../images/ui/routes-dark.png#gh-dark-mode-only)
