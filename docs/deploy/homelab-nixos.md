# NixOS Deployment

Use this procedure to deploy Alcatraz cells on a NixOS host or VM placed on a dedicated DMZ
VLAN. Do not run cells on a host inside the trusted LAN or management VLAN.

## Prerequisites

- A dedicated NixOS host or VM on an isolated VLAN (for example, `192.168.50.10/24`).
- Router or firewall access to configure off-host stateful rules between the LAN and the cell
  VLAN.
- `networking.nftables.enable = true` on the NixOS host.
- Overlay credentials stored with `agenix`, `sops-nix`, or systemd encrypted credentials.

## 1. Configure off-host router firewall rules

```mermaid
flowchart TD
    LAN["Trusted LAN VLAN (192.168.10.0/24)"] -->|"stateful allow on route ports"| Router{"Router Firewall"}
    Router -->|"no NAT (preserves client IP)"| Nix["NixOS Cell VLAN (192.168.50.10)"]
    Nix -->|"alcatraz.slice nftables drops RFC1918/CGNAT"| WAN["WAN + Public DNS (1.1.1.1)"]
    WAN --> Overlay["Untrusted Overlay"]
    Nix -. "Blocked: Cell VLAN -> LAN" .-> Router
```

Apply these rules on your router before starting any cell so isolation holds even if the NixOS
host is compromised:

1. Allow `LAN -> Cell VLAN` on declared route ports (stateful). Add no rule allowing
   `Cell VLAN -> LAN`.
2. Block `Cell VLAN` from reaching all other VLANs, including management.
3. Allow `Cell VLAN -> WAN` for overlay control planes and relays. Point the cell VLAN's DNS at a
   public resolver (such as `1.1.1.1` or `9.9.9.9`) rather than a LAN address.
4. Route between the LAN and the cell VLAN without NAT so cells observe real client IPs.

**Verification:** from the NixOS host, attempt to open a TCP connection to a known LAN host
(canary). The connection must time out or be rejected:

```sh
nc -zv -w 3 192.168.10.1 22
```

Expected result: non-zero exit (connection refused or timed out). Do not proceed if this
succeeds.

## 2. Enable `services.alcatraz` in NixOS

Add this repository as a flake input and configure one entry under `services.alcatraz.cells` per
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
      # Health and metrics remain host-firewalled unless explicitly enabled:
      # openObservabilityFirewall = true;
    };
  };
}
```

Rebuild and switch:

```sh
sudo nixos-rebuild switch --flake .#<host>
```

## 3. Verify service hardening and isolation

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

`openFirewall` opens declared proxy routes and the Admin UI according to their source CIDRs.
Health and metrics ports require `openObservabilityFirewall = true`. When nginx on the same
machine fronts all public names, bind Alcatraz listeners to loopback and set
`openFirewall = false`; nginx then owns the public listener and selects each local route.

## Operations and teardown

- **Renew an ephemeral cell's TTL:**

  ```sh
  sudo cell renew --state-dir /var/lib/alcatraz/friend-ts --ttl 8h
  sudo systemctl restart alcatraz-friend-ts.service
  ```

- **Start an ad-hoc ephemeral cell outside NixOS config:**

  ```sh
  sudo cell up -f ./cell.yaml --ttl 8h --secrets-dir ./secrets
  ```

- **Teardown a persistent cell (deregisters peer from the overlay):**

  ```sh
  sudo systemctl stop alcatraz-friend-ts.service
  sudo cell deregister --config /path/to/cell.yaml --state-dir /var/lib/alcatraz/friend-ts
  ```
