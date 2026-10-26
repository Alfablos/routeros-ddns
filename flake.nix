{
  description = "RouterOS DDNS";
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs?ref=nixpkgs-unstable";
    oxalica-rust.url = "github:oxalica/rust-overlay";
    oxalica-rust.inputs.nixpkgs.follows = "nixpkgs";
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      oxalica-rust,
      crane,
      ...
    }:
    let
      rustVersion = "1.96.1";
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs
          [
            "x86_64-linux"
            "aarch64-linux"
          ]
          (
            system:
            let
              pkgs = import nixpkgs {
                inherit system;
                config.allowUnfree = true;
                overlays = [ oxalica-rust.overlays.default ];
              };
              rustToolchain = getRustToolchain pkgs;
              craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
            in
            f { inherit pkgs rustToolchain craneLib; }
          );
      getRustToolchain =
        pkgs:
        if builtins.pathExists ./rust-toolchain.toml then
          (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml)
        else
          pkgs.rust-bin.stable."${rustVersion}".default.override {
            extensions = [
              "rust-src"
              "clippy"
              "rust-analyzer"
              "rustfmt"
              "cargo"
              "rustc"
            ];
          };
    in
    {
      packages = forAllSystems (
        { pkgs, craneLib, ... }: # ... ignores the other arguments the function is called with (rustToolchain)
        let
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter =
              name: type:
              let
                baseName = baseNameOf name;
                # tests/ is needed too: the check phase compiles src/main.rs, which
                # includes tests/support/mod.rs, and the tests read tests/assets/.
                # examples/ too: routeros_ddns declares its example in Cargo.toml.
                isInSrc = (builtins.match ".*/(src|tests|examples)($|/.*)" (toString name)) != null;
                # Keep crates/ and each crates/<package>/ so the filter can reach their files.
                isPackageDir =
                  type == "directory" && (builtins.match ".*/crates(/[^/]+)?" (toString name)) != null;
              in
              (isInSrc || isPackageDir || baseName == "Cargo.toml" || baseName == "Cargo.lock");
          };
          # The root manifest is a virtual workspace without a [package] table,
          # so the name and version come from the application package.
          releaseBuildArgs = {
            inherit src;
            inherit (craneLib.crateNameFromCargoToml { cargoToml = ./crates/rosddns/Cargo.toml; })
              pname
              version
              ;
            cargoExtraArgs = "--locked --package rosddns";
            # The build sandbox has no system trust store; reqwest's rustls client
            # fails to build without one, so the check phase gets the nixpkgs bundle.
            SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
          };
          releaseCargoArtifacts = craneLib.buildDepsOnly releaseBuildArgs;
          releasePackage = craneLib.buildPackage (releaseBuildArgs // { inherit releaseCargoArtifacts; });

          debugBuildArgs = releaseBuildArgs // {
            CARGO_PROFILE = "dev";
          };
          debugCargoArtifacts = craneLib.buildDepsOnly debugBuildArgs;
          debugPackage = craneLib.buildPackage (debugBuildArgs // { inherit debugCargoArtifacts; });
        in
        {
          default = releasePackage;
          debug = debugPackage;
        }
      );

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.system}.default}/bin/rosddns";
        };
        debug = {
          type = "app";
          program = "${self.packages.${pkgs.system}.debug}/bin/rosddns";
        };
      });

      devShells = forAllSystems (
        { pkgs, rustToolchain, ... }: # ... ignores the other arguments the function is called with (craneLib)
        {
          default = pkgs.mkShell {
            packages =
              with pkgs;
              [
                mold
                llvmPackages.bintools
                pkg-config

                rustToolchain
                bacon
                just
                pre-commit
                # No `surrealdb` here: nixpkgs ships server 3.0.0, which the
                # application refuses (it needs 3.3 or later, see
                # routeros_ddns::db::MINIMUM_SERVER_VERSION). Tests use the embedded
                # engine; a server comes from the docker-compose.yml fixture.
                mermaid-cli
                asciidoctor

                cargo-watch
                cargo-expand
                cargo-audit
                cargo-nextest
                cargo-tarpaulin
                cargo-criterion
                cargo-sort
                cargo-deny
                cargo-hack

                nodejs # IDEs and Agents
                python313 # IDEs and Agents
                git
              ]
              ++ (pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.mold ]);

            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
            RUSTFLAGS = if pkgs.stdenv.hostPlatform.isLinux then "-C link-arg=-fuse-ld=mold" else "";

            shellHook = ''
              echo

              alias v=nvim
              alias vim=nvim
              alias fmt="cargo fmt --all"
              alias lint="cargo clippy --all-targets --all-features -- -D warnings"
              alias check="cargo check --all-targets --all-features"

              echo "Development aliases:"
              echo "  fmt: Format all code"
              echo "  lint: Run clippy with deny warnings"
              echo "  check: Run cargo check"

              alias test="cargo nextest run"
              alias coverage="cargo tarpaulin --out html"
              alias bench="cargo criterion"

              echo "Testing aliases:"
              echo "  test: Run tests with nextest"
              echo "  coverage: Generate coverage report"
              echo "  bench: Run benchmarks"

              alias audit="cargo audit"
              alias deny="cargo deny check"
              alias sort-deps="cargo sort"

              echo "Security aliases:"
              echo "  audit: Check for security vulnerabilities"
              echo "  deny: Check licenses and dependencies"
              echo "  sort-deps: Sort Cargo.toml dependencies"

              echo
            '';
          };
        }
      );
    };
}
