{
  overlay,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;

  cfg = config.security.selinux;

in
{
  imports = [
    ./build.nix
    ./modules
    ./refpolicy.nix
    ./restorecond.nix
  ];

  options.security.selinux = {
    enable = mkOption {
      type = types.bool;
      default = false;
      example = true;
      description = ''
        Whether to enable SELinux support via [SENix](https://github.com/Naxdy/SENix).
      '';
    };

    booleans = mkOption {
      type = types.submodule {
        freeformType = types.attrsOf types.bool;
      };
      default = { };
      defaultText = "Defaults are provided by various modules.";
      example = {
        dbus_broker_system_bus = true;
        dbus_can_network = true;
      };
      description = ''
        Booleans for consumption by tunable policies.

        This is used to the `booleans.local` file in `/etc/selinux/targeted`.
      '';
    };

    overlayPackages = mkOption {
      type = types.bool;
      default = true;
      example = false;
      description = ''
        Whether to add an overlay to nixpkgs that enables SELinux support for various packages.
      '';
    };

    policyVersion = mkOption {
      type = types.nullOr types.int;
      default = null;
      example = 33;
      description = ''
        The SELinux policy version to target when compiling and linking the policy.

        Passed to `checkpolicy` and to the build-time `semodule` link via
        `policy-version` in `semanage.conf`. If `null`, the toolchain default is
        used.
      '';
    };

    postBuildRelabel = mkOption {
      type = types.bool;
      default = true;
      example = false;
      description = ''
        Whether to add a post build hook that relabels store paths whenever a derivation is built.

        For automatic relabling of other directories, see `config.services.restorecond`.
      '';
    };

    exclusions = {
      etc = lib.mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [
          "selinux/restorecond.conf"
        ];
        description = ''
          Attribute names of `config.environment.etc` to not include in the automatic relabeling to `etc_t`.

          You should only need to add entries to this if you encounter issues with infinite recursion.
        '';
        apply = lib.unique;
      };
      systemdUnits = lib.mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [
          "restorecond.service"
        ];
        description = ''
          Attribute names of `config.systemd.units` to not include in the automatic relabeling to `systemd_unit_t`.

          You should only need to add entries to this if you encounter issues with infinite recursion.
        '';
        apply = lib.unique;
      };
      systemdPackages = lib.mkOption {
        type = types.listOf types.package;
        default = [ ];
        description = ''
          Packages containing systemd units to not include in the automatic relabeling to `systemd_unit_t.`

          You should only need to add entries to this if you encounter issues with infinite recursion.
        '';
      };
    };

    modules = mkOption {
      type = types.attrsOf (
        types.submodule (
          { config, ... }:
          {
            options = {
              name = mkOption {
                type = types.str;
                readOnly = true;
                internal = true;
                default = config._module.args.name;
                description = ''
                  Name of this policy module, as referenced by `policy_module` in the module's type enforcement rules.

                  Defaults to the attribute name under `modules`.
                '';
              };
              layer = mkOption {
                type = types.str;
                default = "senix";
                example = "apps";
                description = ''
                  The "layer" this module is placed under.

                  Defaults to `senix` in order to not conflict with any existing layers / modules
                  within the refpolicy. If a layer + module combination already exists in the refpolicy,
                  options declared under `config.security.selinux.modules.*` take precedence.
                '';
              };
              interface = mkOption {
                type = types.nullOr (
                  types.submodule {
                    options = {
                      summary = mkOption {
                        type = types.str;
                        example = ''
                          Policy for kernel threads, proc filesystem,
                          and unlabeled processes and objects.
                        '';
                        description = ''
                          Summary description of this module, for the generated docs.
                        '';
                      };
                      desc = mkOption {
                        type = types.nullOr types.lines;
                        default = null;
                        example = ''
                          <p>
                            Policy for kernel threads, proc filesystem,
                            and unlabeled processes and objects.
                          </p>
                        '';
                        description = ''
                          Long-form description of this module, for the generated docs.

                          Contents are XML fragments (e.g. `<p>...</p>`), placed inside the
                          module's `<desc>` element.
                        '';
                      };

                      required = mkOption {
                        type = types.nullOr types.str;
                        default = null;
                        example = ''
                          This module has initial SIDs.
                        '';
                        description = ''
                          Setting this to anything other than `null` marks this module as "required",
                          with the reason provided by this option.
                        '';
                      };

                      exports = mkOption {
                        type = types.attrsOf (
                          types.submodule {
                            options = {
                              type = mkOption {
                                type = types.enum [
                                  "interface"
                                  "template"
                                ];
                                default = "interface";
                                example = "template";
                                description = ''
                                  The kind of exported macro this entry is.

                                  One module can export both `interface(...)` and
                                  `template(...)` macros, so the kind is declared per entry.
                                '';
                              };
                              summary = mkOption {
                                type = types.str;
                                example = ''
                                  Allows the kernel to start userland processes
                                  by dynamic transitions to the specified domain.
                                '';
                                description = ''
                                  Summary description of this interface, for the generated docs.
                                '';
                              };
                              desc = mkOption {
                                type = types.nullOr types.lines;
                                default = null;
                                example = ''
                                  <p>
                                    Allows the kernel to start userland processes
                                    by dynamic transitions to the specified domain.
                                  </p>
                                '';
                                description = ''
                                  Long-form description of this interface, for the generated docs.

                                  Contents are XML fragments (e.g. `<p>...</p>`), placed inside
                                  the interface's `<desc>` element.
                                '';
                              };

                              params = mkOption {
                                type = types.attrsOf (
                                  types.submodule {
                                    options = {
                                      name = mkOption {
                                        type = types.str;
                                        description = ''
                                          The symbolic name of this parameter, as used in the docs.
                                        '';
                                      };
                                      description = mkOption {
                                        type = types.str;
                                        description = ''
                                          The description of this parameter.
                                        '';
                                      };
                                      optional = mkOption {
                                        type = types.bool;
                                        default = false;
                                        description = ''
                                          Whether this parameter is optional.
                                        '';
                                      };
                                      unused = mkOption {
                                        type = types.bool;
                                        default = false;
                                        description = ''
                                          Whether the interface does not actually use this parameter.
                                        '';
                                      };
                                    };
                                  }
                                );
                                default = { };
                                example = lib.literalExpression ''
                                  {
                                    "$1" = {
                                      name = "domain";
                                      description ="The process type entered by the kernel.";
                                    };
                                  }
                                '';
                                description = ''
                                  An attribute set of parameters this interface supports.

                                  Attribute names are the variable names used within the interface body, following the schema of `$n`
                                  where `n` is a nonzero positive integer incrementing with parameter count.
                                '';
                              };

                              gen_require = mkOption {
                                type = types.nullOr types.lines;
                                default = null;
                                example = ''
                                  type kernel_t;
                                '';
                                description = ''
                                  Contents of the `gen_require` block at the start of this interface.
                                '';
                              };

                              content = mkOption {
                                type = types.lines;
                                example = ''
                                  domain_dyntrans_type(kernel_t)
                                  allow kernel_t self:process setcurrent;
                                  allow kernel_t $1:process dyntransition;
                                '';
                                description = ''
                                  Main body contents of this interface.
                                '';
                              };

                              infoflow = mkOption {
                                type = types.nullOr (
                                  types.submodule {
                                    options = {
                                      type = mkOption {
                                        type = types.enum [
                                          "none"
                                          "read"
                                          "write"
                                          "both"
                                        ];
                                        description = ''
                                          The direction of information flow this interface grants.
                                        '';
                                      };
                                      weight = mkOption {
                                        type = types.nullOr (
                                          types.enum [
                                            "1"
                                            "2"
                                            "3"
                                            "4"
                                            "5"
                                            "6"
                                            "7"
                                            "8"
                                            "9"
                                            "10"
                                          ]
                                        );
                                        default = null;
                                        description = ''
                                          The weight of this information flow, for the generated docs.

                                          The docs DTD allows 1..10.
                                        '';
                                      };
                                    };
                                  }
                                );
                                default = null;
                                description = ''
                                  Information flow of this interface, for the generated docs.

                                  Declared as `<infoflow type="…" weight="…"/>`; a `none` flow has
                                  no weight.
                                '';
                              };

                              # The docs XML distinguishes interfaces whose content touches a
                              # role (`rolecap`) or that declare a role base (`rolebase`).
                              rolecap = mkOption {
                                type = types.bool;
                                default = false;
                                description = ''
                                  Whether this interface grants a role capability.
                                '';
                              };
                              rolebase = mkOption {
                                type = types.bool;
                                default = false;
                                description = ''
                                  Whether this interface declares a role base.
                                '';
                              };
                            };
                          }
                        );
                        default = { };
                        description = ''
                          Interfaces / macros exported by this module.

                          Attribute names are the names of the individual interfaces.
                        '';
                      };
                    };
                  }
                );
                default = null;
                description = ''
                  Exported macros / (`.if`) declarations for this module, with their documentation.

                  The module summary must be provided, or else the module won't be included in
                  the final policy; `sedoctool.py` registers a module in `modules.conf` only when
                  its XML documentation carries a `<summary>`. The interface entries are
                  themselves documented through `summary`, `desc` and `params`.
                '';
              };
              typeEnforcement = mkOption {
                type = types.nullOr types.lines;
                default = null;
                description = ''
                  Type enforcement (`.te`) rules for this module.
                '';
              };
              fileContext = mkOption {
                type = types.submodule {
                  options = {
                    storePaths = mkOption {
                      type = types.attrsOf (types.listOf types.pathInStore);
                      default = { };
                      description = ''
                        A list of Nix store paths to generate the appropriate file context rules for.

                        Any entry in `rules` containing `@attr@` will be replicated for each path listed here.
                      '';
                      apply = lib.mapAttrs (_: value: lib.unique value);
                    };
                    rules = mkOption {
                      type = types.attrsOf (
                        types.oneOf [
                          types.str
                          (types.listOf types.str)
                        ]
                      );
                      default = { };
                      example = {
                        "@my_app@/bin/my_app" = "gen_context(system_u:object_r:my_app_exec_t,s0)";
                        "HOME_DIR/\.cache/my_app(/.*)?" = "gen_context(system_u:object_r:my_app_cache_t,s0)";
                        "@my_app@/lib" = [
                          "-d gen_context(system_u:object_r:my_app_lib_t,s0)"
                          "-l gen_context(system_u:object_r:my_app_lib_t,s0)"
                        ];
                      };
                      description = ''
                        An attribute set of paths with their corresponding context assignments.

                        If a path begins with `@attr@`, that rule will be repeated for every path listed in `storePaths.<attr>`.
                      '';
                    };
                  };
                };
                default = { };
                description = ''
                  File context (`.fc`) rules for this module.
                '';
              };
            };
          }
        )
      );
      default = { };
      description = ''
        An attribute set of extra modules to include in the final policy.
      '';
    };

    mode = mkOption {
      type = types.enum [
        "enforcing"
        "permissive"
        "disabled"
      ];
      default = "permissive";
      example = "enforcing";
      description = ''
        SELinux enforcement mode.
      '';
    };

    metafs = mkOption {
      type = types.submodule {
        options = {
          remountReadOnly = mkOption {
            type = types.bool;
            default = true;
            example = false;
            description = ''
              Whether to remount the store read-only once the boot reaches
              `sysinit`, through `selinux-metafs-remount`.

              metafs only ever mounts *over* `/nix/store`; the mount it covers is
              left exactly as the boot put it there. On an installed system that
              is a writable store, which Nix makes read-only for every process but
              the daemon — the equivalent lock-down on top of metafs is this
              option. Images that need the store writable for every process (the
              installation media, whose store is a live overlay) disable it.
            '';
          };
        };
      };
      default = { };
      description = ''
        Settings for the metafs store overlay.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !lib.any (e: e == "ro") config.boot.nixStoreMountOpts;
        message = ''
          With SELinux enabled, the Nix store must not be mounted readonly.

          Read-only-ness of the store is enforced on top of the metafs overlay instead, by
          `security.selinux.metafs.remountReadOnly` (enabled by default), which remounts it readonly
          once it is safe to do so.

          Please remove `ro` from the options declared in `config.boot.nixStoreMountOpts`, or disable
          `security.selinux.metafs.remountReadOnly` (which leaves the store writable for every
          process), or disable SELinux.
        '';
      }
      {
        assertion = !config.nix.settings.auto-optimise-store;
        message = ''
          `config.nix.settings.auto-optimise-store = true` conflicts with SELinux.

          Since hardlinks share the same inode, and xattrs that carry SELinux labels are attached to specific inodes,
          those two concepts are in direct opposition to one another.

          Though the MetaFS overlay guarantees each store path appears as a unique inode, and forwards link calls to
          the underlying filesystem, running optimisation after every Nix build is unnecessarily taxing.

          It is recommended to use filesystem-level deduplication instead, e.g. something like`config.services.beesd`
          for btrfs filesystems, or native ZFS deduplication.
        '';
      }
      {
        assertion = lib.versionAtLeast config.system.build.kernel.version "6.18";
        message = ''
          `config.security.selinux.enable` requires a minimum kernel version of 6.18, but yours is ${config.system.build.kernel.version}.

          Update your Linux kernel to a more recent version, or disable SELinux.
        '';
      }
    ];

    warnings = lib.mkIf (lib.versionOlder config.system.build.kernel.version "7.4") [
      ''
        security.selinux: The Linux kernel version is ${config.system.build.kernel.version},
        which is older than the minimum supported version of 7.4.

        SENix includes a kernel patch that backports the required functionality,
        though note that this is going to require a rebuild of your kernel.

        To avoid having to build the Linux kernel from scratch, update to
        a supported version.
      ''
    ];

    # We use this to remove `ro` as the store mount option, since our overlay
    # already ensures the underlying store cannot be written to.
    boot.nixStoreMountOpts = lib.mkForce [ ];

    # `metafs` is a FUSE filesystem, and the kernel's FUSE implementation emits
    # no `fsnotify` events, so an inotify-based daemon (`restorecond`) can never
    # observe a store path Nix adds at runtime. Label the outputs of every build
    # here instead.
    #
    # Nix runs the hook after `restoreProcessContext()`, i.e. back in the
    # caller's mount namespace, where `/nix/store` is read-only again whenever
    # `metafs.remountReadOnly` is on. So the relabel is delegated to a transient
    # systemd unit: `PrivateMounts=` gives it a private mount namespace, in
    # which the store can be remounted writable
    # (`LocalStore::makeStoreWritable()` does the same for the daemon).
    # `restorecon` then writes the contexts through the overlay, so they live in
    # metafs' in-memory map like every other label.
    #
    # `DefaultDependencies=no` matters: the hook also runs for builds made during
    # `sysinit` (the installer's `nix-channel-init`), and a service's default
    # dependencies put it `After=sysinit.target` — which those builds are still
    # holding up, so the unit could otherwise never start. The other half of
    # those defaults (being stopped before shutdown) is spelled out below.
    nix.settings.post-build-hook =
      let
        relabelStorePath = pkgs.writeShellScript "senix-relabel-store-path" ''
          ${lib.getExe' pkgs.util-linux "mount"} -o remount,rw,bind /nix/store
          exec ${lib.getExe' pkgs.policycoreutils "restorecon"} -R "$1"
        '';
      in
      lib.mkIf cfg.postBuildRelabel (
        "${pkgs.writeShellScript "senix-post-build-hook" ''
          for out in ''${OUT_PATHS:-}; do
            ${lib.getExe' pkgs.systemd "systemd-run"} --quiet --collect --wait \
              --unit="senix-store-relabel-$$-$RANDOM" \
              --property=DefaultDependencies=no \
              --property=Conflicts=shutdown.target \
              --property=Before=shutdown.target \
              --property=PrivateMounts=yes \
              --property=Type=oneshot \
              ${relabelStorePath} "$out"
          done
        ''}"
      );

    nixpkgs.overlays =
      lib.optionals cfg.overlayPackages [
        (
          final: prev:
          let
            # Building `coreutils` with `selinuxSupport` in this nixpkgs revision trips the
            # bootstrap `fetchurlBoot` (it does not accept `nativeBuildInputs`). Exclude it from
            # the override set until upstream can build SELinux-enabled coreutils during bootstrap.
            # Everything else can be overridden by default.
            overridePkgs = [
              {
                name = "emacs";
                flag = "withSelinux";
              }
              {
                name = "systemd";
                flag = "withSelinux";
              }
              {
                name = "casync";
                flag = "selinuxSupport";
              }
              {
                name = "erofs-utils";
                flag = "selinuxSupport";
              }
              {
                name = "flatpak";
                flag = "withSELinuxModule";
              }
              {
                name = "postgresql";
                flag = "selinuxSupport";
              }
              {
                name = "postgresql_14";
                flag = "selinuxSupport";
              }
              {
                name = "postgresql_15";
                flag = "selinuxSupport";
              }
              {
                name = "postgresql_16";
                flag = "selinuxSupport";
              }
              {
                name = "postgresql_17";
                flag = "selinuxSupport";
              }
              {
                name = "postgresql_18";
                flag = "selinuxSupport";
              }
              {
                name = "linux-pam";
                flag = "withSelinux";
              }
              {
                name = "openssh";
                flag = "withSelinux";
              }
            ];
          in
          builtins.listToAttrs (
            map (
              {
                name,
                flag,
              }:
              {
                inherit name;
                value = prev.${name}.override {
                  ${flag} = true;
                };
              }
            ) overridePkgs
          )
        )
      ]
      ++ [
        overlay
      ];

    systemd.package = lib.mkDefault (
      pkgs.systemd.override {
        withSelinux = true;
      }
    );

    security.pam.package = lib.mkDefault (
      pkgs.linux-pam.override {
        withSelinux = true;
      }
    );

    services.openssh.package = lib.mkDefault (
      pkgs.openssh.override {
        withSelinux = true;
      }
    );

    boot.kernelPatches =
      # The backport needs the passthrough `mmap`/`fadvise` plumbing present
      # since 6.18, and is obsolete once the hook is upstream (v7.4).
      lib.optionals
        (
          lib.versionAtLeast config.system.build.kernel.version "6.18"
          && lib.versionOlder config.system.build.kernel.version "7.4"
        )
        [
          {
            # `posix_fadvise(2)`/`readahead(2)` on a passthrough file execute the
            # FUSE inode's readahead mapping op, which asks the daemon for pages
            # that nothing then reads (all I/O goes to the backing fd), and leaves
            # `POSIX_FADV_DONTNEED` unable to drop the backing page cache. Forward
            # the advice to the backing file like overlayfs does. Backport of
            # upstream 3cfce590fe18 + bf5686121633 with the pre-
            # `fuse_is_passthrough()` passthrough check adapted.
            name = "fuse-passthrough-fadvise";
            patch = ./patches/fuse-passthrough-fadvise.patch;
          }
        ];

    # The store overlay setup mounts the metadata SquashFS via a loop device, so
    # ensure the loop module is available as early as possible.
    boot.kernelModules = [
      "loop"
      "fuse"
    ];

    # The store overlay activation mounts the metadata SquashFS via a loop device
    # from within the initrd (the activation scripts run there during boot), so
    # ensure the loop module is available to the initrd too.
    boot.initrd.kernelModules = [
      "loop"
      "fuse"
    ];

    security.lsm = [
      "selinux"
    ];

    environment = {
      etc = {
        "selinux/config".text = ''
          SELINUX=${cfg.mode}
          SELINUXTYPE=targeted
        '';

        # libsemanage's config parser has no comment syntax, so none of the
        # lines below may be `#` comments. The boot path reads the immutable
        # build artifact through `/etc/selinux/targeted` and needs no store;
        # tools that do want a writable one (`semodule`, `setsebool -P`)
        # create it on the ephemeral `/run`.
        "selinux/semanage.conf".text =
          lib.optionalString (cfg.policyVersion != null) ''
            policy-version = ${toString cfg.policyVersion}
          ''
          + ''
            store-root = /run/selinux
            compiler-directory = ${pkgs.policycoreutils}/libexec/selinux/hll

            [load_policy]
            path = ${lib.getExe' pkgs.policycoreutils "load_policy"}
            [end]

            [setfiles]
            path = ${lib.getExe' pkgs.policycoreutils "setfiles"}
            args = -q -c $@ $<
            [end]

            [sefcontext_compile]
            path = ${lib.getExe' pkgs.libselinux "sefcontext_compile"}
            args = -r $@
            [end]
          '';

        # The immutable policy artifact is exposed through `/etc/selinux`: the
        # kernel policy, the file contexts and the appconfig (seusers,
        # `default_contexts`, `contexts/users/*`, ...). Nothing writes these at
        # runtime, so store-path symlinks suffice; the `selinuxutil` module
        # grants the link traversal that confined readers need.
        "selinux/targeted".source = "${cfg.build.policy}/etc/selinux/targeted";
      };

      systemPackages = [
        pkgs.libselinux
        pkgs.policycoreutils
        pkgs.metafs
      ];
    };

    # Activates a policy on system boot (after initrd) and on switch.
    system.activationScripts = {
      selinux-policy = {
        deps = [
          "etc"
        ];

        text =
          # bash
          ''
            install -d -m0755 /var/lib/selinux
            # The policy (base + all declared modules) is fully linked at build
            # time in `build.policy` and exposed via `environment.etc`; the
            # runtime only loads it.
            # Booleans are baked into the policy defaults, and `setsebool`
            # (without `-P`: there is no writable policy store) applies the
            # configured values on the live policy.
            policy=${lib.escapeShellArg cfg.build.policy}
            skipSELinuxActivation=0

            if [ -f /var/lib/selinux/activate-check ]; then
              if [ "$(cat /var/lib/selinux/activate-check)" == "$policy" ]; then
                skipSELinuxActivation=1
              fi
            fi

            if [ $skipSELinuxActivation -eq 0 ]; then
              ${lib.getExe' pkgs.policycoreutils "load_policy"}
              # The `/etc/selinux/targeted` symlink itself is a rootfs link;
              # `setfiles` does not follow it, so label the artifact it resolves
              # to as well. The artifact this switch activates is labeled by its
              # own file contexts (`@policy@`, see `targeted/system/init.nix`)
              # and must not depend on the boot pass for it: an artifact of an
              # older generation, or one switched into without having been
              # labeled at boot, would otherwise stay `etc_t`, whose blanket
              # rule lacks the `map` grant the compiled contexts need.
              ${lib.getExe' pkgs.policycoreutils "setfiles"} -F \
                /etc/selinux/targeted/contexts/files/file_contexts /etc/selinux/targeted \
                "$policy/etc/selinux/targeted"

              echo "$policy" >/var/lib/selinux/activate-check
            fi
          '';
      };
    };

    # These `environment.etc` entries point at the policy artifact itself, so
    # feeding them back into the policy's `@etc@` file context paths would
    # create an evaluation cycle (`build.policy` → module sources → the etc
    # paths → `build.policy`). The artifact gets its own rules instead.
    security.selinux.exclusions.etc = [
      "selinux/targeted"
    ];

    security.selinux.exclusions.systemdUnits = [
      config.boot.initrd.systemd.services.selinux-init.name
    ];

    boot.initrd.systemd = {
      storePaths = [
        pkgs.attr
        pkgs.policycoreutils
        pkgs.libselinux.bin
        pkgs.metafs
        cfg.build.policy
      ];

      # `semodule`/libsemanage hardcodes the HLL compiler dir and the external
      # `setfiles`/`load_policy`/`sefcontext_compile` commands to `/usr/libexec`
      # and `/sbin`/`/usr/sbin`, none of which exist in the read-only initrd.
      # Supply a `semanage.conf` that points them at the store paths, and use a
      # writable store under `/run` (the initrd `/var` is read-only).
      contents = {
        "/etc/selinux/semanage.conf".text =
          lib.optionalString (cfg.policyVersion != null) ''
            policy-version = ${toString cfg.policyVersion}
          ''
          + ''
            store-root = /run/selinux
            compiler-directory = ${pkgs.policycoreutils}/libexec/selinux/hll

            [load_policy]
            path = ${pkgs.policycoreutils}/bin/load_policy
            [end]

            [setfiles]
            path = ${pkgs.policycoreutils}/bin/setfiles
            args = -q -c $@ $<
            [end]

            [sefcontext_compile]
            path = ${pkgs.libselinux.bin}/bin/sefcontext_compile
            args = $@
            [end]
          '';

        # The immutable policy artifact is exposed through `/etc/selinux` for
        # `load_policy`, `setfiles` and `matchpathcon`.
        "/etc/selinux/targeted".source = "${cfg.build.policy}/etc/selinux/targeted";
        "/etc/selinux/config".text = ''
          SELINUXTYPE=targeted
        '';
      };

      services = {
        # Prepares the necessary prerequisites for mounting the metacopy overlay.
        selinux-init = {
          requiredBy = [ "initrd-fs.target" ];
          before = [ "initrd-fs.target" ];
          path = [
            pkgs.policycoreutils
            pkgs.attr
            pkgs.findutils
            pkgs.libselinux.bin
            pkgs.coreutils
            pkgs.mount
          ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          unitConfig = {
            RequiresMountsFor = [
              "/sysroot/run"
              "/sysroot/nix/store"
            ];
          };
          script = ''
            set -euo pipefail

            fc=/etc/selinux/targeted/contexts/files/file_contexts
            setfiles -F "$fc" /etc/selinux/targeted

            # We let systemd handle the relabeling of the host directories.
            mkdir -p /run/systemd/relabel-extra.d || true
            echo "/etc" >> /run/systemd/relabel-extra.d/10-senix.relabel
            echo "/var" >> /run/systemd/relabel-extra.d/10-senix.relabel
            echo "/home" >> /run/systemd/relabel-extra.d/10-senix.relabel
            echo "/usr" >> /run/systemd/relabel-extra.d/10-senix.relabel
            echo "/nix" >> /run/systemd/relabel-extra.d/10-senix.relabel
            echo "/nix/store" >> /run/systemd/relabel-extra.d/10-senix.relabel

            echo "relabeling initrd..."

            # We need to relabel the initrd's nix store in order to
            # ensure that systemd's post-initrd transition to `init_t` works.
            setfiles -F "$fc" /nix/store
            # The host store is a separate mount, which a recursive
            # `setfiles /sysroot` skips; label it (and `/nix` itself) here
            # instead of stalling the post-switch boot with it.
            setfiles -r /sysroot -F "$fc" /sysroot${config.systemd.package}
            setfiles -r /sysroot -F "$fc" /sysroot${config.boot.kernelPackages.kernel.modules}
            setfiles -r /sysroot -F "$fc" /sysroot -e /sysroot/nix/store

            echo "seeding cgroup labels..."

            # `setfiles`/`restorecon` (and systemd's `label_fix()`) only write a
            # label when it differs from the one that is already there, and for
            # the cgroup tree the file contexts assign exactly the context the
            # kernel computes from `genfscon cgroup2` (`cgroup_t`), so nothing
            # ever stores a label on a cgroup node. The kernel needs one to
            # derive the labels of nodes it creates later
            # (`security_kernfs_init_security()` gives up without it), which is
            # what the policy's cgroup file transitions rely on — e.g.
            # `memory.pressure` becoming `memory_pressure_t`. Write the labels
            # unconditionally to seed the tree.
            find /sys/fs/cgroup -xdev -print0 | while IFS= read -r -d "" path; do
              raw=$(matchpathcon -n "$path" 2>/dev/null) || continue
              label=''${raw##* }
              [ -n "$label" ] || continue
              setfattr -n security.selinux -v "$label" "$path" || true
            done

            # The post-initrd activation script skips its work when the policy
            # artifact is unchanged, so record it here (the initrd `/var` is
            # read-only, the host's is below `/sysroot`).
            install -d -m0755 /sysroot/var/lib/selinux
            echo ${lib.escapeShellArg cfg.build.policy} > /sysroot/var/lib/selinux/activate-check
          '';
        };

        selinux-metafs = {
          requiredBy = [ "selinux-init.service" ];
          before = [ "selinux-init.service" ];
          serviceConfig = {
            Type = "notify";
            ExecStart = "${lib.getExe pkgs.metafs} -f /sysroot/nix/store /sysroot/nix/store -o nosuid,nodev,fscontext=system_u:object_r:senix_meta_t:s0 --seclabel";
            Restart = "on-failure";
            RestartSec = "5s";
            TimeoutStartSec = "30s";
            OOMScoreAdjust = -1000;
            ManagedOOMPreference = "omit";
          };
          unitConfig = {
            StartLimitBurst = 5;
            StartLimitIntervalSec = "60s";
            DefaultDependencies = false;
            IgnoreOnIsolate = true;
            SurviveFinalKillSignal = true;
            RefuseManualStop = true;
            RequiresMountsFor = [
              "/sysroot/nix/store"
            ];
          };
        };
      };
    };

    systemd.services = {
      selinux-metafs-remount = lib.mkIf cfg.metafs.remountReadOnly {
        description = "Remount MetaFS Store";
        wantedBy = [
          "sysinit.target"
        ];
        before = [
          "sysinit.target"
          "shutdown.target"
          "nix-daemon.socket"
          "nix-daemon.service"
        ]
        ++ (lib.optional (
          config.systemd.services ? register-nix-paths
        ) config.systemd.services.register-nix-paths.name);
        after = [
          "local-fs.target"
        ];
        conflicts = [
          "shutdown.target"
        ];
        restartIfChanged = false;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };
        unitConfig.DefaultDependencies = false;
        path = [
          pkgs.util-linux
        ];
        script = ''
          mount --bind /nix/store /nix/store

          mount -o remount,ro,bind /nix/store
        '';
      };

      # `SurviveFinalKillSignal` requires a "companion unit" for the service
      # to survive post switch-root. This is never meant to be run by itself.
      #
      # The value for `ExecStart` doesn't actually matter, but for consistency's
      # sake it's nice to have it be the same as the initrd one.
      selinux-metafs = {
        inherit (config.boot.initrd.systemd.services.selinux-metafs) serviceConfig;
        restartIfChanged = false;
        unitConfig = builtins.removeAttrs config.boot.initrd.systemd.services.selinux-metafs.unitConfig [
          "RequiresMountsFor"
        ];
      };

      senix-run-relabel = {
        description = "Relabel current-system";

        requiredBy = [ "sysinit-reactivation.target" ];
        partOf = [ "sysinit-reactivation.target" ];
        before = [ "systemd-tmpfiles-resetup.service" ];

        unitConfig.DefaultDependencies = false;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };
        path = [ pkgs.policycoreutils ];
        script = ''
          setfiles -F /etc/selinux/targeted/contexts/files/file_contexts /run/current-system
        '';
      };
    };

    # The `systemd-user` PAM stack is what places `systemd --user` into its
    # per-role manager domain: `pam_selinux.so nottys open` computes the
    # default exec context from `/etc/selinux/<type>/contexts`, whose
    # `system_r:init_t` entry maps to e.g. `user_u:user_r:user_systemd_t`.
    # Fedora's stack (`systemd-user`) carries the same close/open pair, placed
    # ahead of the session modules; `close` restores the caller's context, and
    # `open` sets the exec context for the manager the service execs next.
    security.pam.services.systemd-user.rules.session = {
      selinux-close = {
        # Relative orders; NixOS's generated source rules start at 10100.
        order = config.security.pam.services.systemd-user.rules.session.env.order - 100;
        control = "required";
        modulePath = "${config.security.pam.package}/lib/security/pam_selinux.so";
        args = [ "close" ];
      };
      selinux-open = {
        order = config.security.pam.services.systemd-user.rules.session.env.order - 50;
        control = "required";
        modulePath = "${config.security.pam.package}/lib/security/pam_selinux.so";
        args = [
          "nottys"
          "open"
        ];
      };
    };
  };
}
