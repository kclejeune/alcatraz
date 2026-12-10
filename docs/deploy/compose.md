# Docker Compose Deployment

Use this procedure to run Alcatraz cells with Docker Compose on a dedicated DMZ host. Each cell
runs in its own hardened container attached to a dedicated `br-alcatraz-*` bridge network.

## Prerequisites

- A dedicated Linux host in a DMZ VLAN with an off-host stateful firewall blocking
  `DMZ -> Trusted LAN`.
- Docker Engine with Compose v2 and `nftables` enabled.
- Overlay credentials stored in host files readable only by UID `65532` (or mounted via Docker
  secrets).

## 1. Install `DOCKER-USER` egress filtering

```mermaid
flowchart LR
    LAN["Trusted LAN"] -->|"DMZ IP:port"| Host["Docker Host (DMZ VLAN)"]
    Host --> BrA["br-alcatraz-partner-ts (UID 65532, cap_drop ALL)"]
    Host --> BrB["br-alcatraz-lab-wg (UID 65532, cap_drop ALL)"]
    BrA --> DU{"DOCKER-USER nftables"}
    BrB --> DU
    DU -->|"allow WAN"| WAN["Overlay Control Planes & Relays"]
    DU -. "drop RFC1918 / CGNAT / 169.254.0.0/16" .-> Priv["Blocked Private & Metadata Ranges"]
```

Apply `deploy/compose/docker-user.nft` before starting any cell container. It installs rules in
the `DOCKER-USER` chain that block containers on `br-alcatraz-*` bridges from initiating
connections to RFC 1918 private ranges, CGNAT (`100.64.0.0/10`), and cloud metadata
(`169.254.0.0/16`):

```sh
sudo nft -f deploy/compose/docker-user.nft
```

Verify the rules are active:

```sh
sudo nft list chain inet filter DOCKER-USER
```

## 2. Configure `docker-compose.yaml`

The reference stack in `deploy/compose/docker-compose.yaml` runs each cell with:

- `user: "65532:65532"` (non-root distroless user)
- `read_only: true` with a bounded `tmpfs` mount for `/tmp`
- `cap_drop: ["ALL"]` and `security_opt: ["no-new-privileges:true"]`
- `--require-egress-filter` so startup aborts if `169.254.169.254` is reachable
- A dedicated bridge network (`br-alcatraz-<cell>`) per overlay so cells cannot talk to each
  other

```yaml
services:
  partner-ts:
    image: ghcr.io/kclejeune/alcatraz-cell:latest
    command:
      - "--config=/etc/alcatraz/cell.yaml"
      - "--state-dir=/var/lib/alcatraz"
      - "--secrets-dir=/run/secrets"
      - "--require-egress-filter"
    user: "65532:65532"
    read_only: true
    cap_drop: ["ALL"]
    security_opt:
      - "no-new-privileges:true"
    ports:
      - "192.168.50.10:8443:8443/tcp"
      - "192.168.50.10:8443:8443/udp"
    volumes:
      - ./cell.yaml:/etc/alcatraz/cell.yaml:ro
      - ./secrets:/run/secrets:ro
      - partner-ts-state:/var/lib/alcatraz
    networks:
      - br-alcatraz-partner-ts

networks:
  br-alcatraz-partner-ts:
    driver: bridge
    driver_opts:
      com.docker.network.bridge.name: br-alcatraz-partner-ts

volumes:
  partner-ts-state:
```

Always bind published ports to the explicit DMZ interface IP (for example, `192.168.50.10:8443`)
rather than `0.0.0.0`.

## 3. Start and verify

```sh
docker compose -f deploy/compose/docker-compose.yaml up -d
docker compose -f deploy/compose/docker-compose.yaml logs -f partner-ts
```

Confirm isolation from inside the running container:

- Attempts to reach a trusted LAN host or `169.254.169.254` must time out or fail.
- `curl -fsS http://192.168.50.10:8081/readyz` from an allowed `health.sources.cidrs` host returns
  `200 OK`.

## Teardown

- **Ephemeral cell:** `docker compose down` sends `SIGTERM`, triggering `Deregister()` then
  `Close()`.
- **Persistent cell:** stop the container first, then run a one-shot deregister container sharing
  the state volume:

  ```sh
  docker compose stop partner-ts
  docker compose run --rm partner-ts deregister \
    --config=/etc/alcatraz/cell.yaml \
    --state-dir=/var/lib/alcatraz \
    --secrets-dir=/run/secrets
  docker compose down -v
  ```
