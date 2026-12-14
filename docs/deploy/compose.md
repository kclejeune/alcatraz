# Docker Compose Deployment

Use this procedure to run Alcatraz cells with Docker Compose on a dedicated DMZ host. Each cell
runs in its own hardened container attached to a dedicated `br-alcatraz-*` bridge network.

## Prerequisites

- A dedicated Linux host in a DMZ VLAN with an off-host stateful firewall blocking
  `DMZ -> Trusted LAN`.
- Docker Engine with Compose v2 and `nftables` enabled.
- Overlay credentials stored in host files readable only by UID `65532` (or mounted via Docker
  secrets).

## 1. Install the nftables rules

```mermaid
flowchart TD
    LAN["Trusted LAN"] -->|"DMZ IP:port"| Host["Docker Host (DMZ VLAN)"]
    Host --> BrA["br-alcatraz-ts (UID 65532, cap_drop ALL)"]
    Host --> BrB["br-alcatraz-wg (UID 65532, cap_drop ALL)"]
    BrA --> DU{"alcatraz-docker nftables"}
    BrB --> DU
    DU -->|"allow WAN"| WAN["Overlay Control Planes & Relays"]
    DU -. "drop RFC1918 / CGNAT / metadata" .-> Priv["Blocked Private & Metadata Ranges"]
```

Apply `deploy/compose/docker-user.nft` before starting any cell container. It installs rules in
the `inet alcatraz-docker` table that block containers on `br-alcatraz-*` bridges from initiating
connections to RFC 1918 private ranges, CGNAT (`100.64.0.0/10`), and cloud metadata
(`169.254.0.0/16`):

```sh
sudo nft -f deploy/compose/docker-user.nft
```

Verify the rules are active:

```sh
sudo nft list table inet alcatraz-docker
```

## 2. Configure `docker-compose.yaml`

The reference stack in `deploy/compose/docker-compose.yaml` runs each cell with:

- `user: "65532:65532"` (non-root distroless user)
- `read_only: true` with a bounded `tmpfs` mount for `/tmp`
- `cap_drop: ["ALL"]` and `security_opt: ["no-new-privileges:true"]`
- `--require-egress-filter` so startup aborts if `169.254.169.254` is reachable
- A dedicated bridge network (`br-alcatraz-<cell>`) per overlay so cells cannot talk to each
  other

Use the bundled `deploy/compose/cells/friend-ts.yaml`. Replace the upstream, source CIDRs
and the Compose host bind address for your environment. Supply the auth key at
`deploy/compose/secrets/friend-ts-authkey`, readable by the container user. Build from
source before the first release.

## 3. Start and verify

```sh
docker compose -f deploy/compose/docker-compose.yaml up --build -d
docker compose -f deploy/compose/docker-compose.yaml logs -f friend-ts
```

Check startup logs and verify readiness from the configured health client:

- Check the startup logs for an egress filter error.
- `curl -fsS http://192.168.50.10:8081/readyz` from `192.168.10.1`, the example
  `health.sources.cidrs` client, returns `ready` with HTTP 200. Omit the port 8081 mapping
  if you only need health checks inside the bridge network.

## Teardown

Run the following commands from `deploy/compose`. Retain the volume until teardown succeeds.

- **Ephemeral cell:** `docker compose down` sends `SIGTERM`, triggering `Deregister()` then
  `Close()`.
- **Persistent cell:** stop the container first, then run a one-shot deregister container sharing
  the state volume:

  ```sh
  docker compose stop friend-ts
  docker compose run --rm friend-ts deregister \
    --config=/etc/alcatraz/cell.yaml \
    --state-dir=/var/lib/alcatraz \
    --secrets-dir=/run/secrets
  docker compose down -v
  ```
