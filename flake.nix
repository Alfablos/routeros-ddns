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
            targets = [
              "x86_64-unknown-linux-gnu"
              "x86_64-unknown-linux-musl"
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
            # No SSL_CERT_FILE: the clients use the roots built into the binary and
            # never the system store, so the sandbox needs no certificate bundle.
          };
          releaseCargoArtifacts = craneLib.buildDepsOnly releaseBuildArgs;
          releasePackage = craneLib.buildPackage (
            releaseBuildArgs // { cargoArtifacts = releaseCargoArtifacts; }
          );

          debugBuildArgs = releaseBuildArgs // {
            CARGO_PROFILE = "dev";
          };
          debugCargoArtifacts = craneLib.buildDepsOnly debugBuildArgs;
          debugPackage = craneLib.buildPackage (
            debugBuildArgs // { cargoArtifacts = debugCargoArtifacts; }
          );

          # Static binaries for RouterOS containers and other hosts without a C
          # library: one musl target per container architecture. `cross` is the
          # nixpkgs set whose C compiler builds the C parts (aws-lc-sys) and links.
          staticPackage =
            target: cross:
            let
              toolchain = pkgs.rust-bin.stable."${rustVersion}".minimal.override {
                targets = [ target ];
              };
              staticCraneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
              cc = "${cross.stdenv.cc}/bin/${cross.stdenv.cc.targetPrefix}cc";
              ar = "${cross.stdenv.cc}/bin/${cross.stdenv.cc.targetPrefix}ar";
              envTarget = pkgs.lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] target);
              args = releaseBuildArgs // {
                pname = "rosddns-${target}";
                CARGO_BUILD_TARGET = target;
                "CARGO_TARGET_${envTarget}_LINKER" = cc;
                "CARGO_TARGET_${envTarget}_RUSTFLAGS" = "-C target-feature=+crt-static";
                "CC_${builtins.replaceStrings [ "-" ] [ "_" ] target}" = cc;
                "AR_${builtins.replaceStrings [ "-" ] [ "_" ] target}" = ar;
                nativeBuildInputs = [ pkgs.cmake ];
                # Small binaries for routerboards with little storage: no symbols,
                # whole-program optimisation, one code unit.
                CARGO_PROFILE_RELEASE_STRIP = "symbols";
                CARGO_PROFILE_RELEASE_LTO = "fat";
                CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "1";
                # The tests cannot run on the build machine for every target;
                # `nix build .#default` runs them for the native build.
                doCheck = false;
              };
            in
            staticCraneLib.buildPackage (args // { cargoArtifacts = staticCraneLib.buildDepsOnly args; });

          # No armv5te build (RouterOS devices with the EN7562CT CPU, such as the
          # hEX refresh): the embedded SurrealDB engine needs 64-bit atomics,
          # which armv5te lacks. On stand-by while a replacement is examined.
          static = {
            x86_64 = staticPackage "x86_64-unknown-linux-musl" pkgs.pkgsCross.musl64;
            aarch64 = staticPackage "aarch64-unknown-linux-musl" pkgs.pkgsCross.aarch64-multiplatform-musl;
            armv7 = staticPackage "armv7-unknown-linux-musleabihf" (
              import nixpkgs {
                localSystem = pkgs.stdenv.hostPlatform.system;
                crossSystem.config = "armv7l-unknown-linux-musleabihf";
              }
            );
          };

          # A FROM scratch image that holds only the static binary, as
          # /bin/rosddns. The tar is uncompressed, like `docker save` output,
          # which RouterOS imports. The fixed creation date keeps it reproducible.
          # dockerTools sets no platform variant, so the armv7 image says
          # linux/arm, not linux/arm/v7.
          image =
            binary: architecture:
            pkgs.dockerTools.buildImage {
              name = "rosddns";
              tag = binary.version;
              copyToRoot = binary;
              # The embedded database creates its spill directory here at startup
              # and warns without it.
              extraCommands = "mkdir -m 1777 tmp";
              inherit architecture;
              compressor = "none";
              config = {
                Entrypoint = [ "/bin/rosddns" ];
                # No root: the process only reads its configuration and
                # opens outgoing connections.
                User = "65534:65534";
              };
            };
        in
        {
          default = releasePackage;
          debug = debugPackage;
          static-x86_64 = static.x86_64;
          static-aarch64 = static.aarch64;
          static-armv7 = static.armv7;
          image-x86_64 = image static.x86_64 "amd64";
          image-aarch64 = image static.aarch64 "arm64";
          image-armv7 = image static.armv7 "arm";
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
        let
          muslCc = pkgs.pkgsCross.musl64.stdenv.cc;
          muslGcc = pkgs.writeShellScriptBin "musl-gcc" ''
            exec ${muslCc}/bin/${muslCc.targetPrefix}gcc "$@"
          '';
        in
        {
          default = pkgs.mkShell (
            {
              packages =
                with pkgs;
                [
                  mold
                  llvmPackages.bintools
                  pkg-config
                  cmake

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
                ++ (pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
                  pkgs.mold
                  muslGcc
                ]);

              RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";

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
            }
            // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
              "CARGO_TARGET_${pkgs.stdenv.hostPlatform.rust.cargoEnvVarTarget}_RUSTFLAGS" =
                "-C link-arg=-fuse-ld=mold";
              CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "${muslCc}/bin/${muslCc.targetPrefix}cc";
              CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS = "-C target-feature=+crt-static";
              CC_x86_64_unknown_linux_musl = "${muslCc}/bin/${muslCc.targetPrefix}cc";
              AR_x86_64_unknown_linux_musl = "${muslCc}/bin/${muslCc.targetPrefix}ar";
            }
          );
        }
      );
    };
}
