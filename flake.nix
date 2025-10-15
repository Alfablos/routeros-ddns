{
  description = "RouterOS Cloudflare DDNS client";
  inputs = {
    # nixpkgs.url = "github:nixos/nixpkgs?rev=041c867bad68dfe34b78b2813028a2e2ea70a23c";
    nixpkgs.url = "github:nixos/nixpkgs?rev=6c5963357f3c1c840201eda129a99d455074db04";
    crate2nix = {
      url = "github:nix-community/crate2nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # # Nightly and macrobacktrace
    # fenix = {
    #   url = "github:nix-community/fenix";
    #   inputs.nixpkgs.follows = "nixpkgs";
    # };
    oxalica-rust.url = "github:oxalica/rust-overlay";
    nix-shells.url = "github:Alfablos/nix-shells";
  };

  outputs =
    {
      self,
      nixpkgs,
      crate2nix,
      oxalica-rust,
      nix-shells,
    }:
    let
      rustVersion = "1.90.0";
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs
          [
            "x86_64-linux"
            "aarch64-linux"
          ]
          (
            system:
            f (
              import nixpkgs {
                inherit system;
                overlays = [ oxalica-rust.overlays.default ];
              }
            )
          );
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          buildRust =
            cargoNixOverrides:
            let
              cargoNix =
                pkgs.callPackage ./Cargo.nix {
                  inherit buildRustCrateForPkgs;
                }
                // cargoNixOverrides;
              buildRustCrateForPkgs =
                pkgs:
                pkgs.buildRustCrate.override {
                  defaultCrateOverrides = pkgs.defaultCrateOverrides // {
                    mikrotik-cloudflare-ddns = attrs: {
                      # nativeBuildInputs = with pkgs; [ protobuf ];
                    };
                  };
                };
            in
            cargoNix.rootCrate.build;
        in
        {
          default = buildRust { };
          debug = buildRust { release = false; };
        }
      );

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.system}.default}";
        };
        debug = {
          type = "app";
          program = "${self.packages.${pkgs.system}.debug}";
        };
        crate2nix = {
          type = "app";
          program = "${nixpkgs.legacyPackages.${pkgs.system}.crate2nix}/bin/crate2nix";
        };
      });
      devShells = forAllSystems (pkgs: {
        default = nix-shells.devShells.${pkgs.system}.rust-stable {
          version = rustVersion;
          withPkgs = with pkgs; [
            (writeShellScriptBin "rustrover" "tmux new -d 'rust-rover .'")
          ];
        };
      });
    };
}
