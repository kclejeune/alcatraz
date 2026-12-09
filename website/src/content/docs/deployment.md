---
title: Deployment Targets
description: Running Alcatraz on NixOS, Docker Compose, Kubernetes, and AWS Transit Gateway.
---

# Deployment Targets

- **NixOS (`nix/module.nix`):** Import `nixosModules.alcatraz` from the repo flake. Requires
  `networking.nftables.enable = true` and an explicit `listen.address` per cell.
- **Docker Compose (`deploy/compose/`):** Per-cell `br-alcatraz-*` bridge networks, `cap_drop: [ALL]`,
  `read_only: true`, non-root UID `65532`, `--require-egress-filter`, and `docker-user.nft`.
- **Kubernetes (`deploy/kubernetes/`):** Install the `cells.alcatraz.kclj.io` CRD,
  `ValidatingAdmissionPolicy`, `warden run` controller, and per-cell Helm chart.
- **AWS Transit Gateway:** Enforce one-way reachability with AWS Network Firewall (preventive)
  or Network Access Analyzer (detective) and keep NACLs out of direction control.
