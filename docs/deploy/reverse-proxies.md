# Reverse Proxy Integration

Alcatraz keeps the `cell` binary focused on overlay isolation. When you need DNS-01 ACME
providers, path or header rewrites, response caching, WAF rules, or forward-auth middleware, place
a dedicated reverse proxy in front of Alcatraz.

```mermaid
flowchart TD
    Client["Client (Browser / API / TCP)"] --> Edge["Edge Proxy (Caddy / Traefik / nginx / Gateway API)"]
    Edge -->|"L7: mTLS + trustedHeader"| L7["Cell L7 Listener (CIDR + auth verify + scrub)"]
    Edge -->|"L4: PROXY Protocol v2"| L4["Cell L4 / SNI Listener (trustedProxies + CIDR)"]
    L7 --> Dial["Userspace Overlay Dialer"]
    L4 --> Dial
    Dial --> Up["Remote Overlay Service"]
```

_The edge proxy terminates public TLS and middleware without holding overlay credentials; L7
routes hand off identity over mTLS and `trustedHeader`, L4 routes preserve client IPs over PROXY
Protocol v2, and the cell dials only declared overlay upstreams._

## Integration matrix

| Edge proxy                 | L7 auth handoff                          | L4 client IP preservation                         | Best fit                                     |
| -------------------------- | ---------------------------------------- | ------------------------------------------------- | -------------------------------------------- |
| **Caddy**                  | `forward_auth` + mTLS (`trustedHeader`)  | Optional plugin                                   | Simplest automatic HTTPS, DNS-01, and HTTP/3 |
| **Traefik**                | ForwardAuth + `serversTransport` mTLS    | Native TCP PROXY Protocol v2                      | Docker Compose and Kubernetes stacks         |
| **nginx**                  | `proxy_ssl_*` mTLS                       | `stream` with `proxy_protocol v2` (nginx 1.31.4+) | Existing nginx or NixOS DMZ hosts            |
| **Kubernetes Gateway API** | `HTTPRoute` to `alcatraz-<cell>` Service | `TLSRoute` or L4 PROXY v2                         | Cluster-native ingress with `ReferenceGrant` |

## Caddy

Connect Caddy to Alcatraz over mTLS with `trustedHeader` so the cell verifies both the proxy's
client certificate and the forwarded user identity:

### Cell manifest (`partner-ts.yaml`)

```yaml
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: partner-ts
spec:
  listen:
    address: 192.168.50.10
  sources:
    cidrs:
      - 192.168.10.2/32 # Caddy host IP only
  overlay:
    driver: tailscale
    credentialsRef: { name: partner-ts-authkey, key: authkey }
  routes:
    - name: photos
      listen:
        port: 8443
        protocol: https
        tls:
          certRef: { name: cell-tls, key: tls.crt }
          keyRef: { name: cell-tls, key: tls.key }
          minVersion: "1.3"
      upstream:
        host: photos.tail1234.ts.net
        port: 443
        tls: { mode: reoriginate }
      auth:
        inbound:
          mode: trustedHeader
          trustedHeader:
            userHeader: Remote-User
            groupsHeader: Remote-Groups
            from:
              cidrs: [192.168.10.2/32]
              mtls:
                caRef: { name: proxy-ca, key: ca.crt }
                allowedSANs:
                  dns: [caddy.internal]
        upstream:
          mode: passthrough
          forwardIdentity: true
```

### `Caddyfile`

```caddyfile
photos.example.com {
    # Optional: authenticate via Authelia / Authentik before forwarding to Alcatraz.
    forward_auth authelia.internal:9091 {
        uri /api/authz/forward-auth
        copy_headers Remote-User Remote-Groups
    }

    reverse_proxy https://192.168.50.10:8443 {
        transport http {
            tls_client_auth /etc/caddy/certs/caddy.crt /etc/caddy/certs/caddy.key
            tls_trusted_ca_certs /etc/caddy/certs/cell-ca.crt
        }
    }
}
```

## Traefik

Traefik supports both L7 forward-auth over mTLS and L4 TCP/TLS passthrough with PROXY Protocol v2.
Pair the L7 configuration below with the same `Cell` manifest shape shown under [Caddy](#caddy),
substituting Traefik's client IP and certificate SAN.

### L7 HTTP with ForwardAuth (`dynamic.yaml`)

```yaml
http:
  routers:
    photos:
      rule: "Host(`photos.example.com`)"
      entryPoints: [websecure]
      tls:
        certResolver: letsencrypt
      middlewares: [authelia]
      service: alcatraz-photos

  services:
    alcatraz-photos:
      loadBalancer:
        serversTransport: alcatraz-mtls
        servers:
          - url: "https://192.168.50.10:8443"

  serversTransports:
    alcatraz-mtls:
      rootCAs:
        - /etc/traefik/certs/cell-ca.crt
      certificates:
        - certFile: /etc/traefik/certs/traefik.crt
          keyFile: /etc/traefik/certs/traefik.key
```

### L4 TCP and TLS passthrough with PROXY Protocol v2

```yaml
tcp:
  routers:
    db-tls:
      rule: "HostSNI(`db.example.com`)"
      entryPoints: [websecure]
      tls:
        passthrough: true
      service: alcatraz-db

  services:
    alcatraz-db:
      loadBalancer:
        proxyProtocol:
          version: 2
        servers:
          - address: "192.168.50.10:5432"
```

On the cell route, set `sources.proxyProtocol.trustedProxies: [192.168.10.2/32]` so Alcatraz
accepts PROXY v2 headers only from Traefik and evaluates `sources.cidrs` against the real client
IP.

## nginx

Pair the L7 block below with the `Cell` manifest shape shown under [Caddy](#caddy) (substituting
nginx's client IP and certificate SAN). For L4 `stream` forwarding, configure
`sources.proxyProtocol.trustedProxies` and send outbound PROXY Protocol v2 (requires nginx OSS
1.31.4+ or NGINX Plus PLS.37.2.0.1 CR+).

### L7 HTTPS with mTLS (`nginx.conf`)

```nginx
server {
    listen 443 ssl http2;
    server_name photos.example.com;

    ssl_certificate     /etc/nginx/certs/public.crt;
    ssl_certificate_key /etc/nginx/certs/public.key;

    location / {
        proxy_pass https://192.168.50.10:8443;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_ssl_protocols TLSv1.3;
        proxy_ssl_certificate     /etc/nginx/certs/nginx-client.crt;
        proxy_ssl_certificate_key /etc/nginx/certs/nginx-client.key;
        proxy_ssl_trusted_certificate /etc/nginx/certs/cell-ca.crt;
        proxy_ssl_verify on;
    }
}
```

### L4 `stream` with PROXY Protocol v2

```nginx
stream {
    server {
        listen 5432;
        proxy_pass 192.168.50.10:5432;
        proxy_protocol v2;
    }
}
```

Sending PROXY Protocol v2 requires nginx OSS 1.31.4 or later (or NGINX Plus PLS.37.2.0.1 CR or
later). `proxy_protocol on;` sends PROXY Protocol v1 (text), which Alcatraz rejects. For older
nginx deployments that need client IP preservation, use a v2-capable TCP proxy such as
[Traefik](#traefik) or HAProxy.

## Kubernetes Gateway API

On Kubernetes, `warden` reconciles a ClusterIP `Service` (`alcatraz-<cell>`) for every `Cell`
CRD. Point an `HTTPRoute` or `TLSRoute` at that `Service` (with a `ReferenceGrant` when the
`Gateway` runs in a separate namespace):

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: photos
  namespace: alcatraz-partner-ts
spec:
  parentRefs:
    - name: edge-gateway
      namespace: gateway-system
  hostnames:
    - photos.example.com
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /
      backendRefs:
        - name: alcatraz-partner-ts
          port: 8443
```

Include the Gateway controller pod CIDR in the `Cell`'s `sources.cidrs` (or configure PROXY
Protocol v2 for an L4 gateway).
