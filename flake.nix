{
  description = "Alcatraz - single-direction userspace overlay proxy";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          version = nixpkgs.lib.strings.trim (builtins.readFile ./VERSION);
        in
        {
          alcatraz = pkgs.buildGoModule {
            pname = "alcatraz";
            inherit version;
            src = self;
            vendorHash = "sha256-P9lZoUgWNiJ9KTRIExVZIrrVKU/Wp2lVGJHff+XqUDI=";
            subPackages = [
              "cmd/alcatraz"
              "cmd/cell"
              "cmd/warden"
            ];
            env.CGO_ENABLED = 0;
            ldflags = [
              "-s"
              "-w"
              "-X main.version=${version}"
            ];
            meta.mainProgram = "alcatraz";
          };
          default = self.packages.${system}.alcatraz;
        }
      );

      nixosModules = {
        alcatraz = import ./nix/module.nix;
        default = self.nixosModules.alcatraz;
      };

      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          nixos-module-hardening = import ./nix/tests.nix { inherit pkgs self; };
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              go
              golangci-lint
            ];
          };
        }
      );
    };
}
