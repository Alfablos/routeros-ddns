{
  description = "RouterOS Cloudflare DDNS client";
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs?rev=041c867bad68dfe34b78b2813028a2e2ea70a23c";
    crate2nix = {
      url = "github:nix-community/crate2nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # # Nightly and macrobacktrace
    # fenix = {
    #   url = "github:nix-community/fenix";
    #   inputs.nixpkgs.follows = "nixpkgs";
    # };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      crate2nix,
      fenix,
      flake-utils
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        buildRust = cargoNixOverrides:
        let
          cargoNix = pkgs.callPackage ./Cargo.nix {
            inherit buildRustCrateForPkgs;
          } // cargoNixOverrides;
          buildRustCrateForPkgs = pkgs: pkgs.buildRustCrate.override {
            defaultCrateOverrides = pkgs.defaultCrateOverrides // {
              mikrotik-cloudflare-ddns = attrs: {
                nativeBuildInputs = with pkgs; [ protobuf ];
              };
            };
          };
        in cargoNix.rootCrate.build;
      in
      {
        packages.default = buildRust { };
        packages.debug = buildRust { release = false; };

        devShells =
          let
              rustMixed = with pkgs; symlinkJoin {
                name = "rust-mixed";
                # Do NOT include rustup. Rustrover will go nuts trying to call cargo with rustup flags.
                paths = [ rustc cargo rust-analyzer clippy cargo-watch rustfmt rustPlatform.rustcSrc ];
                # paths = [ fenix-toolchain rustPlatform.rustcSrc ];
              };
              # fenix-toolchain = fenix.packages.${system}.default.toolchain;
          in
          {
            default = pkgs.mkShell {
              # inputsFrom = [ self.packages.${system}.default ];
              RUST_SRC_PATH = "${rustMixed}/library";
              buildInputs = with pkgs; [
                llvmPackages.bintools
                pkg-config
                rustMixed
                nodejs-slim
              ];
              shellHook = ''
                alias rustrover="tmux new -d '$HOME/.local/share/JetBrains/Toolbox/apps/rustrover/bin/rustrover .'"
                alias v=nvim

                echo "Rust version: $(rustc --version)"
                echo "Cargo version: $(cargo --version)"
                echo "Rust toolchain location: ${rustMixed}/bin"
                echo "Rust stdlib location: ${rustMixed}/library"
                echo "RUST_SRC_PATH (stdlib location): ${rustMixed}/library"
              '';
            };
          };
      }
    );
}
