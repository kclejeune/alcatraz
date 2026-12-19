{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.alcatraz;
  yamlFormat = pkgs.formats.yaml { };

  deniedIPv4 = [
    "169.254.0.0/16"
    "10.0.0.0/8"
    "172.16.0.0/12"
    "192.168.0.0/16"
    "100.64.0.0/10"
  ];
  deniedIPv6 = [
    "fe80::/10"
    "fc00::/7"
  ];

  anyDenyPrivate = lib.any (c: c.denyPrivateRanges) (lib.attrValues cfg.cells);
  anyOpenFirewall = lib.any (c: c.openFirewall) (lib.attrValues cfg.cells);

  renderCellYaml =
    name: cellCfg:
    yamlFormat.generate "alcatraz-${name}.yaml" {
      apiVersion = "alcatraz.kclj.io/v1alpha1";
      kind = "Cell";
      metadata = {
        inherit name;
      };
      spec = cellCfg.settings;
    };

  cellSubmodule = lib.types.submodule (
    { name, config, ... }:
    {
      options = {
        settings = lib.mkOption {
          type = yamlFormat.type;
          description = "Alcatraz Cell spec (alcatraz.kclj.io/v1alpha1). Must set listen.address explicitly.";
        };
        credentials = lib.mkOption {
          type = lib.types.attrsOf lib.types.path;
          default = { };
          description = "Map of credential names to secret file paths loaded via systemd LoadCredential.";
        };
        encryptedCredentials = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Use LoadCredentialEncrypted instead of LoadCredential.";
        };
        denyPrivateRanges = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Install nftables egress rules on alcatraz.slice denying private, CGNAT, and metadata ranges.";
        };
        openFirewall = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Add nftables input rules for declared proxy routes and the Admin UI, scoped to their listen addresses and source CIDRs.";
        };
        openObservabilityFirewall = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Also add host input rules for health and metrics listeners when openFirewall is enabled.";
        };
      };
    }
  );
in
{
  options.services.alcatraz = {
    enable = lib.mkEnableOption "Alcatraz single-direction userspace overlay proxy cells";

    package = lib.mkOption {
      type = lib.types.package;
      description = "Alcatraz package providing the cell binary.";
    };

    dnsResolvers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "1.1.1.1"
        "9.9.9.9"
      ];
      description = "DNS resolver IPs allowed from alcatraz.slice when denyPrivateRanges is enabled.";
    };

    cells = lib.mkOption {
      type = lib.types.attrsOf cellSubmodule;
      default = { };
      description = "Declarative Alcatraz cells, each running as its own hardened systemd service.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      (lib.mapAttrsToList (name: cellCfg: {
        assertion = (cellCfg.settings.listen or { }) ? address && (cellCfg.settings.listen.address != "");
        message = "services.alcatraz.cells.${name}.settings.listen.address must be set explicitly on NixOS.";
      }) cfg.cells)
      ++ lib.optional (anyDenyPrivate || anyOpenFirewall) {
        assertion = config.networking.nftables.enable;
        message = "services.alcatraz requires networking.nftables.enable = true when denyPrivateRanges or openFirewall is enabled.";
      };

    systemd.slices.alcatraz = {
      description = "Alcatraz isolated overlay proxy cells";
    };

    # nft resolves cgroupv2 paths when loading rules. Create the slice first; it is absent
    # during a pure Nix build, so omit only that match from the build-time syntax check.
    networking.nftables.preCheckRuleset = lib.mkIf anyDenyPrivate (
      lib.mkAfter ''
        sed -i 's/socket cgroupv2 level 1 "alcatraz.slice" //g' ruleset.conf
      ''
    );

    systemd.services = lib.mkMerge [
      (lib.mkIf anyDenyPrivate {
        nftables = {
          requires = [ "alcatraz.slice" ];
          after = [ "alcatraz.slice" ];
        };
      })
      (lib.mapAttrs' (
        name: cellCfg:
        let
          credDirective =
            if cellCfg.encryptedCredentials then "LoadCredentialEncrypted" else "LoadCredential";
          credList = lib.mapAttrsToList (k: v: "${k}:${v}") cellCfg.credentials;
          cfgFile = renderCellYaml name cellCfg;
        in
        lib.nameValuePair "alcatraz-${name}" {
          description = "Alcatraz overlay proxy cell (${name})";
          wantedBy = [ "multi-user.target" ];
          after = [ "network-online.target" ];
          wants = [ "network-online.target" ];
          serviceConfig = {
            Slice = "alcatraz.slice";
            ExecStart = "${lib.getExe cfg.package} cell --config ${cfgFile} --state-dir /var/lib/alcatraz/${name}${lib.optionalString cellCfg.denyPrivateRanges " --require-egress-filter"}";
            Restart = "on-failure";
            RestartSec = "5s";
            MemoryMax = "256M";
            TasksMax = 256;

            # Hardening
            DynamicUser = true;
            StateDirectory = "alcatraz/${name}";
            StateDirectoryMode = "0700";
            NoNewPrivileges = true;
            CapabilityBoundingSet = "";
            AmbientCapabilities = "";
            ProtectSystem = "strict";
            ProtectHome = true;
            PrivateTmp = true;
            PrivateDevices = true;
            ProtectKernelTunables = true;
            ProtectKernelModules = true;
            ProtectControlGroups = true;
            LockPersonality = true;
            MemoryDenyWriteExecute = true;
            RestrictAddressFamilies = [
              "AF_INET"
              "AF_INET6"
              "AF_UNIX"
            ];
            SystemCallFilter = [ "@system-service" ];
            IPAddressDeny = [
              "169.254.0.0/16"
              "fe80::/10"
            ];
            "${credDirective}" = credList;
          };
        }
      ) cfg.cells)
    ];

    # socket cgroupv2 rules reference /sys/fs/cgroup/alcatraz.slice, which does not exist in the
    # pure Nix build sandbox used by networking.nftables.checkRuleset.
    networking.nftables.checkRuleset = lib.mkIf anyDenyPrivate (lib.mkDefault false);

    networking.nftables.tables.alcatraz = lib.mkIf anyDenyPrivate {
      family = "inet";
      content = ''
        chain egress {
          type filter hook output priority 0; policy accept;
          socket cgroupv2 level 1 "alcatraz.slice" ct state established,related accept
          ${lib.concatMapStringsSep "\n" (
            dns:
            let
              fam = if lib.hasInfix ":" dns then "ip6" else "ip";
            in
            ''
              socket cgroupv2 level 1 "alcatraz.slice" ${fam} daddr ${dns} udp dport 53 accept
              socket cgroupv2 level 1 "alcatraz.slice" ${fam} daddr ${dns} tcp dport 53 accept''
          ) cfg.dnsResolvers}
          socket cgroupv2 level 1 "alcatraz.slice" ip daddr { ${lib.concatStringsSep ", " deniedIPv4} } drop
          socket cgroupv2 level 1 "alcatraz.slice" ip6 daddr { ${lib.concatStringsSep ", " deniedIPv6} } drop
        }
      '';
    };

    networking.firewall.extraInputRules = lib.mkIf anyOpenFirewall (
      lib.concatStringsSep "\n" (
        lib.mapAttrsToList (
          _: cellCfg:
          let
            addr = cellCfg.settings.listen.address;
            defaultCidrs = (cellCfg.settings.sources or { }).cidrs or [ ];
            enabledRoutes = lib.filter (r: r.enabled or true) (cellCfg.settings.routes or [ ]);
            ui = cellCfg.settings.ui or { };
            uiEndpoint = lib.optional (ui ? mode && ui.mode != "off") ui;
            observabilityEndpoints = lib.optionals cellCfg.openObservabilityFirewall (
              lib.optional (cellCfg.settings ? health) cellCfg.settings.health
              ++ lib.optional (cellCfg.settings ? metrics) cellCfg.settings.metrics
            );
            mkRule =
              bindAddr: proto: port: cidrs:
              let
                v4 = lib.filter (c: !(lib.hasInfix ":" c)) cidrs;
                v6 = lib.filter (c: lib.hasInfix ":" c) cidrs;
                isV6Addr = lib.hasInfix ":" bindAddr;
                matched = if isV6Addr then v6 else v4;
                fam = if isV6Addr then "ip6" else "ip";
              in
              lib.optionalString (matched != [ ])
                "${fam} daddr ${bindAddr} ${fam} saddr { ${lib.concatStringsSep ", " matched} } ${proto} dport ${toString port} accept";
          in
          lib.optionalString cellCfg.openFirewall (
            lib.concatStringsSep "\n" (
              (lib.concatMap (
                r:
                let
                  rAddr = (r.listen or { }).address or addr;
                  cidrs = (r.sources or { }).cidrs or defaultCidrs;
                  proto = r.listen.protocol or "tcp";
                  isH3 = proto == "https" && (r.listen.http3 or false);
                in
                if proto == "udp" then
                  [ (mkRule rAddr "udp" r.listen.port cidrs) ]
                else if isH3 then
                  [
                    (mkRule rAddr "tcp" r.listen.port cidrs)
                    (mkRule rAddr "udp" r.listen.port cidrs)
                  ]
                else
                  [ (mkRule rAddr "tcp" r.listen.port cidrs) ]
              ) enabledRoutes)
              ++ (map (
                ep: mkRule (ep.address or addr) "tcp" ep.port ((ep.sources or { }).cidrs or defaultCidrs)
              ) (uiEndpoint ++ observabilityEndpoints))
            )
          )
        ) cfg.cells
      )
    );
  };
}
