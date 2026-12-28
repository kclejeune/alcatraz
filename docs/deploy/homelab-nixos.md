# NixOS Deployment

Deploy Alcatraz cells on a dedicated NixOS host or VM placed on an isolated DMZ VLAN. Do not run
cells on a host inside the trusted LAN or management VLAN.

## Prerequisites

- A dedicated NixOS host or VM on an isolated VLAN (for example, `192.168.50.10/24`).
- Router or firewall access to configure off-host stateful rules between the LAN and the cell
  VLAN.
- `networking.nftables.enable = true` on the NixOS host.
- Overlay credentials managed by `agenix`, `sops-nix`, or systemd encrypted credentials.

## 1. Configure off-host router firewall rules

```mermaid
flowchart TD
    LAN["Trusted LAN VLAN (192.168.10.0/24)"] -->|"stateful allow on route ports"| Router{"Router Firewall"}
    Router -->|"no NAT (preserves client IP)"| Nix["NixOS Cell VLAN (192.168.50.10)"]
    Nix -->|"alcatraz.slice nftables drops RFC1918/CGNAT"| WAN["WAN + Public DNS (1.1.1.1)"]
    WAN --> Overlay["Untrusted Overlay"]
    Nix -. "Blocked: Cell VLAN -> LAN" .-> Router
```

*Stateful off-host router rules enforce one-way initiation from the LAN into the NixOS DMZ VLAN so
isolation holds even if the NixOS host kernel is compromised.*

Apply these rules on your router before starting any cell:

1. Allow `LAN -> Cell VLAN` on declared route ports (stateful). Add no rule allowing
   `Cell VLAN -> LAN`.
2. Block `Cell VLAN` from reaching all other VLANs, including management.
3. Allow `Cell VLAN -> WAN` for overlay control planes and relays. Point the cell VLAN's DNS at a
   public resolver (such as `1.1.1.1` or `9.9.9.9`) rather than a LAN resolver.
4. Route between the LAN and the cell VLAN without NAT so cells observe real client IPs.

Verify from the NixOS host that a TCP canary connection to a known listening LAN host fails:

```sh
nc -zv -w 3 192.168.10.1 22
```

Expected result: non-zero exit (connection refused or timed out). Abort if the connection
succeeds.

## 2. Enable `services.alcatraz` in NixOS

Add this repository as a flake input and declare one entry under `services.alcatraz.cells` per
overlay:

```nix
{
  networking.nftables.enable = true;

  services.alcatraz = {
    enable = true;
    package = inputs.alcatraz.packages.${pkgs.system}.default;
    cells.friend-ts = {
      settings = {
        enabled = true;
        listen.address = "192.168.50.10"; # required on NixOS
        overlay = {
          driver = "tailscale";
          credentialsRef = { name = "authkey"; };
          tailscale = {
            hostname = "homelab-proxy";
            tags = [ "tag:guest-proxy" ];
          };
        };
        lifecycle = { mode = "ephemeral"; ttl = "8h"; };
        sources.cidrs = [ "192.168.10.0/24" ];
        routes = [
          {
            name = "nas-ssh";
            listen = { port = 2222; protocol = "tcp"; };
            upstream = { host = "100.101.12.4"; port = 22; };
            auth.inbound.mode = "none";
          }
        ];
      };
      credentials.authkey = config.age.secrets.friend-ts-authkey.path;
      denyPrivateRanges = true;
      openFirewall = true;
      # Health and metrics stay closed at the host firewall unless enabled:
      # openObservabilityFirewall = true;
    };
  };
}
```

Rebuild and switch:

```sh
sudo nixos-rebuild switch --flake .#<host>
```

- `openFirewall` opens declared proxy routes and the Admin UI scoped to their bind addresses and
  source CIDRs.
- Health and metrics ports require `openObservabilityFirewall = true`.
- When a local reverse proxy (such as nginx on the same host) fronts public hostnames, bind
  Alcatraz listeners to `127.0.0.1` and set `openFirewall = false` (see
  [Reverse Proxy Integration](reverse-proxies.md)).

## 3. Verify service hardening and firewall rules

Run these checks on the NixOS host:

```sh
systemctl status alcatraz-friend-ts.service
systemd-analyze security --no-pager alcatraz-friend-ts.service
sudo nft list table inet alcatraz
sudo nft list table inet nixos-fw | grep 2222
```

Expected results:

- `alcatraz-friend-ts.service` is `active (running)`.
- `table inet alcatraz` contains the `alcatraz.slice` egress drop rules for private, CGNAT, and
  link-local ranges.
- `table inet nixos-fw` contains the scoped input rule for `192.168.50.10` port `2222` from
  `192.168.10.0/24`.

## Operations and teardown

- **Renew an ephemeral cell's TTL:**

  ```sh
  sudo cell renew --state-dir /var/lib/alcatraz/friend-ts --ttl 8h
  sudo systemctl restart alcatraz-friend-ts.service
  ```

- **Start an ad-hoc ephemeral cell outside NixOS configuration:**

  ```sh
  sudo cell up -f ./cell.yaml --ttl 8h --secrets-dir ./secrets
  ```

- **Decommission a persistent cell (deregisters peer from the overlay):**

  ```sh
  sudo systemctl stop alcatraz-friend-ts.service
  sudo cell deregister --config /path/to/cell.yaml --state-dir /var/lib/alcatraz/friend-ts
  ```
