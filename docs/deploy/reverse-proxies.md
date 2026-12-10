# Reverse Proxy Integration (Caddy, Traefik, nginx, Gateway API)

Alcatraz keeps the `cell` binary small and focused on overlay isolation. When you want full
edge-proxy capabilities (DNS-01 ACME providers, complex path/header rewrites, response caching,
WAF, or forward-auth middleware), place a dedicated reverse proxy in front of Alcatraz.

```mermaid
flowchart TD
    Client["Client (Browser / API)"] --> Edge["Edge Proxy (Caddy / Traefik / nginx / Gateway API)"]
    Edge -->|"mTLS or trustedHeader + CIDR / PROXY v2"| Cell["Alcatraz Cell (DMZ)"]
    Cell -->|"Userspace overlay dial"| Up["Remote Overlay Service"]
```

The edge proxy never holds overlay credentials or joins the VPN, and the cell never exposes complex
internet-facing middleware inside the DMZ.

## Caddy (recommended)

Caddy provides automatic HTTPS (including DNS-01 plugins), HTTP/3, and forward-auth with minimal
configuration. Connect Caddy to Alcatraz over mTLS (or a CIDR-restricted LAN hop with
`trustedHeader`):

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

Traefik works well in Docker Compose and Kubernetes stacks, supporting both L7 forward-auth and L4
TCP/TLS passthrough with PROXY Protocol v2.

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

### L4 TCP / TLS passthrough with PROXY Protocol v2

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
accepts the PROXY v2 header only from Traefik and evaluates `sources.cidrs` against the real client
IP.

## nginx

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
        proxy_protocol on;
    }
}
```

## Kubernetes Gateway API

On Kubernetes, `warden` reconciles a standard ClusterIP `Service` (`alcatraz-<cell>`) for every
`Cell` CRD. Point any Gateway API `HTTPRoute` or `TLSRoute` directly at that `Service` (with a
`ReferenceGrant` if the `Gateway` lives in a separate namespace):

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

Make sure the `Cell`'s `sources.cidrs` includes the Gateway controller pod CIDR (or enable PROXY
Protocol v2 when using an L4 gateway).
