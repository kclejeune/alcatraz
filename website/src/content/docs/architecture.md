---
title: Architecture and Isolation
description: Four-layer defense-in-depth isolation model and off-host environment contract.
---

# Architecture and Isolation

Each overlay network is joined by a dedicated `cell` process inside an isolated DMZ segment.
Consumers on the trusted network initiate connections to the cell; the cell dials out to
declared upstreams on the overlay.

## Four isolation layers

1. **Process:** Pure userspace netstack, zero overlay listeners, overlay-DNS-only resolution, and
   strict prefix-checked dialing.
2. **Host / pod:** Hardened `DynamicUser` systemd units + `alcatraz.slice` nftables (NixOS),
   `cap_drop: [ALL]` + `read_only: true` + `br-alcatraz-*` networks (Compose), or restricted Pod
   Security + default-deny `NetworkPolicy` (Kubernetes).
3. **Between overlays:** Separate OS processes, credentials, and identities per overlay; `warden`
   never carries data-plane traffic.
4. **Network (off-host, required):** Stateful DMZ firewall rules allowing only the trusted
   network to initiate connections into the cell segment.
