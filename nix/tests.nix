{ pkgs, self }:
pkgs.testers.runNixOSTest {
  name = "alcatraz-module-hardening";

  nodes = {
    cellhost =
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
              ui = {
                mode = "view";
                port = 9091;
                sources.cidrs = [ "192.168.10.0/24" ];
                auth = {
                  mode = "none";
                  allowUnauthenticated = true;
                };
              };
              health = {
                port = 9092;
                sources.cidrs = [ "192.168.10.0/24" ];
              };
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

    lanpeer =
      { pkgs, ... }:
      {
        networking.firewall.allowedTCPPorts = [ 9999 ];
        networking.interfaces.eth1.ipv4.addresses = [
          {
            address = "192.168.50.20";
            prefixLength = 24;
          }
        ];
        systemd.services.canary-listener = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 9999 --bind 192.168.50.20";
        };
      };
  };

  testScript = ''
    start_all()
    cellhost.wait_for_unit("multi-user.target")
    lanpeer.wait_for_unit("canary-listener.service")
    lanpeer.wait_for_open_port(9999, "192.168.50.20")

    # 1. Verify alcatraz.slice nftables egress filter rules exist
    cellhost.succeed("nft list table inet alcatraz | grep -q 'alcatraz.slice'")
    cellhost.succeed("nft list table inet alcatraz | grep -q '169.254.0.0/16'")
    cellhost.succeed("nft list table inet alcatraz | grep -q '100.64.0.0/10'")
    cellhost.succeed("nft list table inet alcatraz | grep -q '192.168.0.0/16'")

    # 2. Verify scoped firewall input rule for route port 2222
    cellhost.succeed("nft list table inet nixos-fw | grep -q '2222'")
    # The Admin UI is explicitly scoped; health stays closed unless opted in.
    cellhost.succeed("nft list table inet nixos-fw | grep -q '9091'")
    cellhost.fail("nft list table inet nixos-fw | grep -q '9092'")

    # 3. Verify systemd hardening score via systemd-analyze security
    summary = cellhost.succeed("systemd-analyze security --no-pager alcatraz-demo.service | tail -n 1")
    print("systemd-analyze security:", summary)
    # Extract numeric exposure score (e.g., "→ Overall exposure level for alcatraz-demo.service: 1.6 SAFE")
    import re
    m = re.search(r":\s+([0-9]+\.[0-9]+)", summary)
    assert m is not None, f"Could not parse exposure score from: {summary}"
    score = float(m.group(1))
    assert score <= 3.0, f"Expected hardened exposure score <= 3.0, got {score} ({summary})"

    # 4. Canary egress probe: a process inside alcatraz.slice must be blocked from reaching private IP 192.168.50.20:9999
    cellhost.fail(
      "systemd-run --wait --pipe --slice=alcatraz.slice -- ${pkgs.curl}/bin/curl -fsS --max-time 2 http://192.168.50.20:9999/"
    )
  '';
}
