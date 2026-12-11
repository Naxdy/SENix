{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      treefmt-nix,
      fenix,
      crane,
    }:
    let
      inherit (nixpkgs) lib;

      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forEachSupportedSystem =
        f:
        lib.genAttrs supportedSystems (
          system:
          let
            pkgs = import nixpkgs {
              inherit system;
              config.allowUnfree = true;
              overlays = [
                fenix.overlays.default
                self.overlays.default
              ];
            };

            treefmtEval = treefmt-nix.lib.evalModule pkgs (
              import ./treefmt.nix {
                inherit rustToolchain;
              }
            );

            treefmt = treefmtEval.config.build.wrapper;

            rustToolchain = pkgs.fenix.stable.withComponents [
              "cargo"
              "clippy"
              "rust-analyzer"
              "rust-src"
              "rust-std"
              "rustc"
              "rustfmt"
            ];
          in
          f {
            inherit
              pkgs
              rustToolchain
              system
              treefmt
              treefmtEval
              ;
          }
        );
    in
    {
      devShells = forEachSupportedSystem (
        {
          pkgs,
          rustToolchain,
          treefmt,
          ...
        }:
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.python3
              rustToolchain
              treefmt
            ];
          };
        }
      );

      packages = forEachSupportedSystem (
        { pkgs, system, ... }:
        let
          senixPackages = builtins.removeAttrs (pkgs.pkgsStatic.callPackage ./pkgs.nix { inherit crane; }) [
            "override"
            "overrideAttrs"
            "overrideDerivation"
          ];
        in
        senixPackages
        // {
          installation-cd-minimal =
            (lib.nixosSystem {
              inherit system;
              modules = [
                (import ./iso/installation-cd-minimal.nix {
                  inherit nixpkgs;
                  senix = self;
                })
              ];
            }).config.system.build.isoImage;

          # Counterpart to the `installation-cd-boot` test, only used as a benchmark.
          bench-installation-cd-boot-bare-store =
            pkgs.callPackage ./tests/installation-cd-boot-bare-store/test.nix
              {
                inherit system;
                nixosLib = nixpkgs.lib;
                nixpkgsSrc = pkgs.path;
                senixFlake = self;
              };
        }
      );

      overlays.default = final: prev: {
        inherit (self.packages.${final.stdenv.hostPlatform.system}) metafs;
      };

      formatter = forEachSupportedSystem ({ treefmt, ... }: treefmt);

      nixosModules.senix = import ./nixos {
        overlay = self.overlays.default;
      };

      checks = forEachSupportedSystem (
        {
          system,
          pkgs,
          treefmtEval,
          ...
        }:
        let
          testsFrom =
            pname:
            lib.mapAttrs' (name: value: {
              name = "${pname}-${name}";
              inherit value;
            }) self.packages.${system}.${pname}.passthru.tests;
        in
        (testsFrom "metafs")
        // (testsFrom "metafs-slow")
        // (testsFrom "sepol2nix")
        // {
          treefmt = treefmtEval.config.build.check self;

          selinux-enforce = pkgs.callPackage ./tests/selinux-enforce/test.nix {
            inherit (self.nixosModules) senix;
          };

          restorecond-store = pkgs.callPackage ./tests/restorecond-store/test.nix {
            inherit (self.nixosModules) senix;
          };

          metafs = pkgs.callPackage ./tests/metafs/test.nix {
            inherit (self.nixosModules) senix;
            metafs = self.packages.${system}.metafs-slow;
          };

          metafs-failure = pkgs.callPackage ./tests/metafs-failure/test.nix {
            inherit (self.nixosModules) senix;
          };

          selinux-switch = pkgs.callPackage ./tests/selinux-switch/test.nix {
            inherit (self.nixosModules) senix;
          };

          # currently fails due to upstream kwin bug
          # plasma-login = pkgs.callPackage ./tests/plasma-login/test.nix {
          #   inherit (self.nixosModules) senix;
          # };

          fixed-output = pkgs.callPackage ./tests/fixed-output/test.nix {
            inherit (self.nixosModules) senix;
          };

          installation-cd-boot = pkgs.callPackage ./tests/installation-cd-boot/test.nix {
            inherit system;
            nixosLib = nixpkgs.lib;
            nixpkgsSrc = pkgs.path;
            senixFlake = self;
          };
        }
      );
    };
}
