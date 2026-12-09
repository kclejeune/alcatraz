{ pkgs, self }:
pkgs.testers.runNixOSTest {
  name = "alcatraz-module-hardening";

  nodes.cellhost =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.alcatraz ];

      networking.nftables.enable = true;
      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = "192.168.50.10";
          prefixLength = 24;
        }
      ];

      environment.etc."alcatraz-test-key".text = "test-key-placeholder";

      services.alcatraz = {
        enable = true;
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.alcatraz;
        cells.demo = {
          settings = {
            enabled = false; # Disabled so VM test does not attempt outbound overlay dial
            listen.address = "192.168.50.10";
            overlay = {
              driver = "tailscale";
              credentialsRef = {
                name = "authkey";
              };
            };
            lifecycle = {
              mode = "ephemeral";
              ttl = "1h";
            };
            sources.cidrs = [ "192.168.10.0/24" ];
            routes = [
              {
                name = "ssh";
                listen = {
                  port = 2222;
                  protocol = "tcp";
                };
                upstream = {
                  host = "100.64.0.10";
                  port = 22;
                };
                auth.inbound.mode = "none";
              }
            ];
          };
          credentials.authkey = "/etc/alcatraz-test-key";
          denyPrivateRanges = true;
          openFirewall = true;
        };
      };
    };

  testScript = ''
    cellhost.wait_for_unit("multi-user.target")
    cellhost.succeed("nft list table inet alcatraz | grep -q 'alcatraz.slice'")
    cellhost.succeed("nft list table inet alcatraz | grep -q '169.254.0.0/16'")
    cellhost.succeed("nft list table inet nixos-fw | grep -q '2222'")
    score = cellhost.succeed("systemd-analyze security --no-pager alcatraz-demo.service | tail -n 1")
    print("systemd-analyze security:", score)
  '';
}
