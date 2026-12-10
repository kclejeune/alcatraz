# Architecture and Isolation

Alcatraz enforces single-direction access through four defense-in-depth layers. Each untrusted
overlay network is joined by its own `cell` process inside an isolated DMZ segment. Consumers on
the trusted network initiate connections to the cell, and the cell dials out strictly to declared
upstreams on the overlay.

## Data flow

```mermaid
flowchart LR
    C["Trusted Client"] -->|"initiate"| FW["Off-Host DMZ Firewall"]
    FW -->|"stateful allow"| SRC["Source CIDR & PROXY v2"]
    SRC --> AUTH["Inbound Auth & Scrubber"]
    AUTH --> DNS["Overlay DNS + Prefix Check"]
    DNS --> NET["Userspace Netstack (no TUN)"]
    NET -->|"dial declared target"| UP["Untrusted Overlay Service"]
    UP -. "inbound blocked (ShieldsUp / BlockInbound)" .-> NET
    NET -. "DMZ -> LAN blocked" .-> FW
```

1. A consumer on the trusted network opens a connection to a cell's declared listen address and
   port.
2. The off-host stateful DMZ firewall permits the connection because it was initiated from the
   trusted network.
3. On accept (or per datagram for UDP and QUIC/HTTP3), the cell validates the client source IP
   against `sources.cidrs` (after parsing PROXY Protocol v2 if `sources.proxyProtocol` is
   configured from a `trustedProxies` peer).
4. The cell verifies inbound authentication (`token`, `trustedHeader`, `jwt`, or SAN-only `mtls`)
   and strips inbound credentials before forwarding.
5. The cell resolves the route's declared upstream host strictly through the overlay driver's
   resolver (`Driver.Resolve`) and verifies that the resolved IP belongs to `Driver.Prefixes()`.
6. The cell dials the upstream through the driver's userspace netstack and proxies the traffic.

No path exists for an overlay peer to initiate a connection into the cell, the cell host, or the
trusted network.

## Four isolation layers

```mermaid
flowchart TB
    L4["Layer 4: Off-Host Network DMZ (stateful one-way firewall, no private routes)"]
    L3["Layer 3: Between Overlays (separate OS process, creds, bridge or namespace per overlay)"]
    L2["Layer 2: Host or Pod Hardening (DynamicUser + nftables / cap_drop ALL / restricted PSS)"]
    L1["Layer 1: Cell Process (userspace netstack, 0 overlay listeners, prefix-checked dialer)"]
    L4 --> L3 --> L2 --> L1
```

### 1. Process layer

- Every overlay driver runs in userspace netstack inside the `cell` process. No kernel TUN device
  is created and no host routes are installed.
- Drivers never bind overlay listeners and enable driver-level inbound blocking (`ShieldsUp` on
  Tailscale, no `ListenTCP` on WireGuard, `BlockInbound` on NetBird).
- `driver.Dialer` rejects any resolved IP outside `Driver.Prefixes()` with
  `ErrOutsideOverlayPrefixes` and never falls back to the host system resolver.
- No generic SOCKS or HTTP `CONNECT` proxy mode exists.

### 2. Host or pod layer

- **NixOS:** `DynamicUser=yes`, empty `CapabilityBoundingSet`, `ProtectSystem=strict`,
  `PrivateDevices=yes`, `IPAddressDeny`, and an `alcatraz.slice` nftables egress chain blocking
  RFC 1918, CGNAT, and link-local ranges.
- **Docker Compose:** `cap_drop: [ALL]`, `read_only: true`, non-root UID `65532`, per-cell
  `br-alcatraz-*` bridge networks, `--require-egress-filter`, and `DOCKER-USER` nftables rules.
- **Kubernetes:** `restricted` Pod Security Standard, `automountServiceAccountToken: false`,
  `RuntimeDefault` seccomp, read-only root filesystem, and a default-deny `NetworkPolicy`.

### 3. Between overlays

- Each untrusted overlay runs in a separate OS process with its own credentials, state directory,
  and network identity.
- A compromised peer or control plane on overlay A cannot pivot through Alcatraz to overlay B.
- On Kubernetes, `warden` reconciles resources via the Kubernetes API and carries zero data-plane
  traffic.

### 4. Network layer (off-host, mandatory)

On-host controls limit the blast radius of an application bug, but they fail if the host kernel is
compromised. Every deployment must enforce one-way reachability outside the cell host:

- Allow `Trusted Network -> DMZ Segment` on declared route ports (stateful).
- Block `DMZ Segment -> Trusted Network` (and all other internal VLANs or VPCs).
- Allow `DMZ Segment -> WAN` for overlay control planes and relays, using a public DNS resolver.
- Verify the boundary with a canary TCP probe from the DMZ host toward a trusted-network IP before
  joining any untrusted overlay.

For full attack scenarios, controls, and residual risks, see the [Threat Model](../THREAT-MODEL.md).
