# Docker Compose Deployment

Deploy Alcatraz cells with Docker Compose on a dedicated DMZ host. Each cell runs in a hardened
container attached to its own `br-alcatraz-*` bridge network.

## Prerequisites

- A dedicated Linux host in a DMZ VLAN behind an off-host stateful firewall blocking
  `DMZ -> Trusted LAN`.
- Docker Engine with Compose v2 and `nftables` enabled.
- Overlay credentials stored in host files readable only by UID `65532` (or mounted via Docker
  secrets).

## 1. Install the host nftables rules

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

_Separate `br-alcatraz-*` bridges prevent cross-cell traffic, while the host `alcatraz-docker`
nftables table blocks container egress to private, CGNAT, and cloud metadata ranges._

Apply `deploy/compose/docker-user.nft` before starting any cell container (or run
`deploy/compose/up.sh` to apply and verify the rules atomically before Compose starts):

```sh
sudo nft -f deploy/compose/docker-user.nft
```

Verify the rules are active:

```sh
sudo nft list table inet alcatraz-docker
```

Expected result: the `inet alcatraz-docker` table lists drop rules for RFC 1918, CGNAT
(`100.64.0.0/10`), and cloud metadata (`169.254.0.0/16`) on `br-alcatraz-*` interfaces. Do not
start containers if the table is missing.

## 2. Configure `docker-compose.yaml`

The reference stack in `deploy/compose/docker-compose.yaml` hardens each container with:

- `user: "65532:65532"` (non-root distroless user)
- `read_only: true` with a bounded `tmpfs` mount for `/tmp`
- `cap_drop: ["ALL"]` and `security_opt: ["no-new-privileges:true"]`
- `--require-egress-filter` so startup aborts if `169.254.169.254` is reachable
- A dedicated bridge network (`br-alcatraz-<cell>`) per overlay so cells cannot reach each other

Prepare the cell manifest and secret before starting Compose:

1. Edit `deploy/compose/cells/friend-ts.yaml` with your upstream host, `sources.cidrs`, and DMZ
   bind address.
2. Place the auth key at `deploy/compose/secrets/friend-ts-authkey` with permissions readable by
   UID `65532`.
3. Use the default tagged image `ghcr.io/kclejeune/alcatraz:v0.1.0` in
   `deploy/compose/docker-compose.yaml`, or pass `--build` in step 3 to build from source.

## 3. Start and verify

```sh
# Pull the tagged v0.1.0 image (add --build to build from source):
docker compose -f deploy/compose/docker-compose.yaml up -d
docker compose -f deploy/compose/docker-compose.yaml logs -f friend-ts
```

Verify startup and readiness:

- Confirm the logs show no egress-filter failure.
- From the allowed `health.sources.cidrs` client (`192.168.10.1` in the example), verify
  readiness:

  ```sh
  curl -fsS http://192.168.50.10:8081/readyz
  ```

  Expected output: `ready` with HTTP `200`. Omit the port `8081` host mapping if health checks
  only run inside the bridge network.

## Teardown

Run these commands from `deploy/compose` and retain the state volume until deregistration
succeeds:

- **Ephemeral cell:** `docker compose down` sends `SIGTERM`, triggering `Deregister()` then
  `Close()`.
- **Persistent cell:** stop the container to unlock state, run a one-shot deregister container
  against the same volume, then remove the stack:

  ```sh
  docker compose stop friend-ts
  docker compose run --rm friend-ts deregister \
    --config=/etc/alcatraz/cell.yaml \
    --state-dir=/var/lib/alcatraz \
    --secrets-dir=/run/secrets
  docker compose down -v
  ```
