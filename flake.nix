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
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      crate2nix,
      fenix,
      oxalica-rust,
      flake-utils
    }:
    let
      rustVersion = "1.84.0";
      forAllSystems = f:
        nixpkgs.lib.genAttrs
        [
          "x86_64-linux"
          "aarch64-linux"
        ]
        (system:
          f (import nixpkgs { inherit system; overlays = [ oxalica-rust.overlays.default ]; })
        );
    in
      {
        packages = forAllSystems (pkgs:
        let
          buildRust = cargoNixOverrides:
          let
            cargoNix = pkgs.callPackage ./Cargo.nix {
              inherit buildRustCrateForPkgs;
            } // cargoNixOverrides;
            buildRustCrateForPkgs = pkgs: pkgs.buildRustCrate.override {
              defaultCrateOverrides = pkgs.defaultCrateOverrides // {
                mikrotik-cloudflare-ddns = attrs: {
                  # nativeBuildInputs = with pkgs; [ protobuf ];
                };
              };
            };
          in cargoNix.rootCrate.build;
        in
        {
          default = buildRust { };
          debug = buildRust { release = false; };
        });

        apps = forAllSystems (pkgs: {
          default = { type = "app"; program = "${self.packages.${pkgs.system}.default}"; };
          debug = { type = "app"; program = "${self.packages.${pkgs.system}.debug}"; };
        });
        devShells = forAllSystems (pkgs:
        let
          rustOverridden = pkgs.rust-bin.stable.${rustVersion}.default.override {
            extensions = [ "rust-src" "clippy" "rust-analyzer" "rustfmt" ];
          };
        in
          {
            default = pkgs.mkShell {
              RUST_SRC_PATH = "${rustOverridden}/lib/rustlib/src/rust";
              packages = with pkgs; [
                llvmPackages.bintools
                pkg-config
                rustOverridden
                nodejs-slim   # For Tabby

                # Since aliases don't work
                (writeShellScriptBin "rustrover" "tmux new -d '$HOME/.local/share/JetBrains/Toolbox/apps/rustrover/bin/rustrover .'")
              ];
              shellHook = ''
                alias v=nvim;

                echo "Rust version: $(rustc --version)"
                echo "Cargo version: $(cargo --version)"
                echo "Rust toolchain location: ${rustOverridden}/bin"
                echo "RUST_SRC_PATH (stdlib location): $RUST_SRC_PATH"
              '';
            };
          });
      };
}
