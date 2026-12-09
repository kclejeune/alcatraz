# Homelab Deployment Guide (NixOS on Isolated VLAN)

This guide covers the initial Alcatraz deployment target: a NixOS host or VM on a dedicated
DMZ VLAN running one hardened systemd unit per overlay via `services.alcatraz`.

## Environment contract (router firewall)

Configure your router/firewall off-host so these rules hold even if the NixOS host is compromised:

1. **One-way reachability:** Allow `LAN -> Cell VLAN` on declared route ports (stateful). Add
   **no** rule allowing `Cell VLAN -> LAN`.
2. **No private routes:** Block `Cell VLAN` from reaching all other VLANs (including management).
3. **Outbound internet:** Allow `Cell VLAN -> WAN` for overlay control planes and relays. Point
   the Cell VLAN's DNS at a public resolver (e.g. `1.1.1.1` / `9.9.9.9`) rather than a LAN IP.
4. **Real client IPs:** Route between LAN and Cell VLAN without NAT so cells see real client IPs.

Verify with a canary probe from the NixOS host attempting to open a TCP connection to a LAN IP —
it must fail.

## NixOS configuration

Add this repo as a flake input and enable `services.alcatraz`:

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
    };
  };
}
```

## Day-2 operations

- **Check systemd hardening:** `systemd-analyze security alcatraz-friend-ts.service`
- **Renew an ephemeral cell's TTL:** `cell renew --state-dir /var/lib/alcatraz/friend-ts --ttl 8h && systemctl restart alcatraz-friend-ts`
- **Deregister a persistent cell before removal:** `systemctl stop alcatraz-friend-ts && cell deregister --config ... --state-dir /var/lib/alcatraz/friend-ts`
- **Ad-hoc cell:** `cell up -f ./cell.yaml --ttl 8h`
