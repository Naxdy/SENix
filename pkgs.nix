{
  crane,
  stdenv,
  lib,
  pkgs,
}:
let
  craneLib = (crane.mkLib pkgs).overrideToolchain (
    p:
    let
      targetToolchain = p.fenix.targets.${stdenv.hostPlatform.rust.rustcTargetSpec}.stable;

      toolchain = p.fenix.stable;
    in
    p.fenix.combine [
      toolchain.cargo
      toolchain.clippy
      toolchain.rust-src
      targetToolchain.rust-std
    ]
  );

  cargoWorkspaceToml = fromTOML (builtins.readFile ./Cargo.toml);

  craneArgs = {
    pname = "senix";
    version = cargoWorkspaceToml.workspace.package.version;

    src = lib.fileset.toSource {
      root = ./.;
      fileset = lib.fileset.unions [
        (craneLib.fileset.commonCargoSources ./pkgs/metafs)
        (craneLib.fileset.commonCargoSources ./.)
        # Parse fixtures are not Rust sources, so `commonCargoSources` drops
        # them; `include_str!` needs them at compile time.
        ./pkgs/sepol2nix/tests
      ];
    };

    # `fuser` is pinned to a git master revision for `FUSE_INTERRUPT`, so cargo
    # cannot fetch it inside the sandbox; crane needs the checkout hash.
    outputHashes = {
      "git+https://github.com/cberner/fuser?rev=0901b294811eb76529e3fff16570c1bdf4efa489#0901b294811eb76529e3fff16570c1bdf4efa489" =
        "sha256-+RwAjVIVs2SkVvKvnpfMpxD18rcnGy1O8Cl50mz9cq8=";
    };

    env = {
      RUSTFLAGS = "-Dwarnings";
    };
  };

  cargoArtifacts = craneLib.buildDepsOnly craneArgs;

  craneBuildArgs = craneArgs // {
    inherit cargoArtifacts;
  };

  mkSenixPackage =
    { pname, ... }@args:
    let
      packageArgs = craneBuildArgs // {
        cargoExtraArgs = "-p ${pname}";
      };
    in
    craneLib.buildPackage (
      packageArgs
      // args
      // {
        passthru.tests = {
          # The test suite evaluates generated expressions, so it needs Nix.
          test = craneLib.cargoTest (packageArgs // { nativeBuildInputs = [ pkgs.nix ]; });

          clippy = craneLib.cargoClippy packageArgs;
        };
      }
    );
  metafsArgs =
    let
      cargoToml = fromTOML (builtins.readFile ./pkgs/metafs/Cargo.toml);
    in
    {
      pname = "metafs";
      meta.mainProgram = "metafs";

      # Ship metafs also as the `mount(8)` FUSE helper under the fstype-specific
      # name. mount(8) resolves helpers as `mount.<fstype>` through its
      # compiled-in search path and prefers the specific name over the generic
      # `mount.fuse`, enabling a plain `mount -t fuse.metafs ...` from fstab.
      postInstall = ''
        ln -s "$out/bin/${cargoToml.package.name}" "$out/bin/mount.fuse.${cargoToml.package.name}"
      '';
    };

in
{
  metafs = mkSenixPackage metafsArgs;

  # The VM test interrupts the deliberately slow lookup that only the feature
  # compiles in; the release package does not carry it.
  metafs-slow = mkSenixPackage (
    metafsArgs // { cargoExtraArgs = "-p metafs --features slow-lookup"; }
  );

  sepol2nix = mkSenixPackage {
    pname = "sepol2nix";
  };
}
