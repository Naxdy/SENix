{ config, lib, ... }: {
  # `systemd-tmpfiles` owns a good part of NixOS's writable tree: `/var`,
  # `/nix/var` (the Nix daemon's state), `/root`, `/lib64`, `/srv` and friends
  # are all created from tmpfiles rules, and on a fresh system they do not
  # exist yet. The reference policy keeps the permissions for that behind this
  # tunable — default off, `gen_tunable(systemd_tmpfiles_manage_all, false)`
  # in `systemd.te` — under which `systemd_tmpfiles_t` may manage objects of
  # every non-security file type. Without it tmpfiles is limited to the types
  # it knows about, so every path outside those is denied: `/nix/var` in the
  # `usr_t`-labelled `/nix`, `/root` in `root_t`, `/lib64` and `/srv` in
  # `root_t`, the chown of the `/run/keys` ramfs root, …
  config.security.selinux.booleans.systemd_tmpfiles_manage_all = lib.mkDefault true;

  # Based on the refpolicy's policy/modules/system/systemd.fc
  config.security.selinux.modules = {
    systemd = {
      # Ported from Fedora
      interface.exports."systemd_read_userdbd_runtime_sock_files" = {
        summary = "Read named sockets in userdbd runtime directory.";
        params = {
          "\$1" = {
            name = "domain";
            description = "Domain allowed access.";
          };
        };
        gen_require = ''
          type systemd_userdbd_runtime_t;
        '';
        content = ''
          init_search_runtime(''$1)
          read_sock_files_pattern(''$1,systemd_userdbd_runtime_t,systemd_userdbd_runtime_t)
        '';
      };

      # Ported from Fedora's `policy/modules/system/systemd.if`. Fedora covers
      # every unit-file type with its `systemd_unit_file_type` attribute (via
      # `systemd_unit_file()`); the reference policy's `init_unit_file()` marks
      # the same set with the `systemdunit` attribute, which `systemd_unit_t`
      # (here: system, initrd and user unit files) belongs to.
      interface.exports."systemd_create_unit_dirs" = {
        summary = "Allow the specified domain to create systemd unit dirs.";
        params = {
          "\$1" = {
            name = "domain";
            description = "Domain allowed access.";
          };
        };
        gen_require = ''
          attribute systemdunit;
        '';
        content = ''
          files_search_var_lib(''$1)
          allow ''$1 systemdunit:dir create;
        '';
      };

      # Ported from Fedora's `policy/modules/system/systemd.if`. Fedora's
      # template also declares `$1_t`/`$1_exec_t` and installs
      # `init_daemon_domain()`/`init_nnp_daemon_domain()`; the domains this is
      # used on here are already declared by the reference policy (its
      # `systemd_role_template`, or the generated `.te` for the daemons), so the
      # port carries the grant part only, to feed the existing domain.
      #
      # The `init_stream_connect()` is not part of the Fedora template itself
      # but of their `systemd_systemctl_common()` (next door in the same file):
      # a user manager is also a client of PID1's varlink services
      # (`/run/systemd/oom/io.systemd.ManagedOOM` for pressure watching,
      # labelled `init_t` by its creator), so the port folds the grant in.
      interface.exports."systemd_domain_template" = {
        summary = "Grant the base access a systemd client domain needs.";
        desc = ''
          <p>
            Reads system state, resolves through nsswitch, queries the SELinux
            enforcing mode and connects to PID1's varlink sockets.
          </p>
        '';
        params = {
          "\$1" = {
            name = "domain";
            description = "Domain allowed access.";
          };
        };
        content = ''
          kernel_read_system_state(''$1)
          auth_use_nsswitch(''$1)
          selinux_get_enforce_mode(''$1)
          init_stream_connect(''$1)
        '';
      };

      # Ported from Fedora's `policy/modules/system/systemd.if`. Fedora keys the
      # read on its `systemd_unit_file_type` attribute, so every unit type is
      # covered. The reference policy only has per-type interfaces
      # (`init_read_generic_units_files()` for `systemd_unit_t`,
      # `systemd_read_user_units_files()` for `systemd_user_unit_t`) and misses
      # the modules that type their units themselves (e.g. `restorecond_unit_t`
      # for `/nix/store/<unit-restorecond.service>`), which are excluded from the
      # automatic `systemdunit` labeling for exactly that reason. Porting the
      # attribute-keyed interface keeps them readable.
      interface.exports."systemd_read_unit_files" = {
        summary = "Allow the specified domain to read all systemd unit files.";
        params = {
          "\$1" = {
            name = "domain";
            description = "Domain allowed access.";
          };
        };
        gen_require = ''
          attribute systemdunit;
        '';
        content = ''
          files_search_var_lib(''$1)
          allow ''$1 systemdunit:dir list_dir_perms;
          allow ''$1 systemdunit:file read_file_perms;
          allow ''$1 systemdunit:lnk_file read_lnk_file_perms;
        '';
      };

      # Ported from Fedora's `policy/modules/system/systemd.if`. As with the
      # read interface above, Fedora keys it on `systemd_unit_file_type`; the
      # reference policy marks the same set with `systemdunit` instead. Fedora
      # bundles `systemd_exec_systemctl()` with the grant — a domain allowed to
      # query every unit is expected to drive them too — and the reference
      # policy has the same-named interface for that half.
      interface.exports."systemd_status_all_unit_files" = {
        summary = "Allow the specified domain to status all systemd unit files.";
        params = {
          "\$1" = {
            name = "domain";
            description = "Domain allowed access.";
          };
        };
        gen_require = ''
          attribute systemdunit;
          class service status;
        '';
        content = ''
          systemd_exec_systemctl(''$1)
          allow ''$1 systemdunit:service status;
        '';
      };

      # `/nix/store` is mounted `nosuid`
      interface.exports."systemd_user_daemon_domain".content = lib.mkAfter ''
        allow ''$1_systemd_t ''$3:process2 nosuid_transition;
      '';

      interface.exports."systemd_role_template".content = lib.mkAfter ''
        allow ''$1_systemd_t ''$1_systemd_tmpfiles_t:process2 nosuid_transition;

        fs_getattr_nsfs_files(''$3);

        userdom_rw_stream(''$1_systemd_t);

        # Needed for PrivateTmp on user units
        files_manage_generic_tmp_dirs(''$1_systemd_t)
        files_relabel_generic_tmp_dirs(''$1_systemd_t)
        files_associate_tmp(''$1_systemd_t)
        files_mounton_tmp(''$1_systemd_t)
        domain_obj_id_change_exemption(''$1_systemd_t)

        selinux_use_status_page(''$3)

        # Namespace setup for user units: the executor forks create a user
        # namespace, mount a temporary tmpfs rootfs at /run/systemd/mount-rootfs,
        # remount it idmapped and unmount it afterwards, all still in this
        # domain. sys_admin is the mount capability inside that namespace;
        # dac_read_search reads the idmapped mounts owned by other uids.
        # files_mounton_non_security() is how refpolicy arms the other
        # namespace builders (bubblewrap, su, sudo).
        allow $1_systemd_t self:user_namespace create;
        allow $1_systemd_t self:cap_userns { dac_read_search sys_admin };
        files_mounton_non_security($1_systemd_t)
        fs_mount_tmpfs($1_systemd_t)
        fs_remount_tmpfs($1_systemd_t)
        fs_unmount_xattr_fs($1_systemd_t)

        files_list_var_lib(''$1_systemd_tmpfiles_t);
        xserver_read_xdm_lib_files(''$1_systemd_tmpfiles_t);

        files_read_usr_files(''$1_systemd_tmpfiles_t);
        fs_list_all(''$1_systemd_tmpfiles_t);
        fs_getattr_tmpfs(''$1_systemd_tmpfiles_t);

        gen_require(`
          type systemd_user_runtime_t;
        ')
        allow ''$1_systemd_tmpfiles_t systemd_user_runtime_t:dir manage_dir_perms;
        allow ''$1_systemd_tmpfiles_t systemd_user_runtime_t:lnk_file manage_lnk_file_perms;
      '';

      fileContext = {
        storePaths = {
          systemd =
            builtins.filter (e: !(lib.any (o: e == o) config.security.selinux.exclusions.systemdPackages))
              [
                config.systemd.package
              ];
          # packages providing systemd units and hooks
          units = lib.unique (
            config.systemd.packages
            ++ (lib.filter lib.isDerivation (
              lib.mapAttrsToList (_: value: value.unit) (
                lib.filterAttrs (
                  name: _: !(lib.elem name config.security.selinux.exclusions.systemdUnits)
                ) config.systemd.units
              )
            ))
          );
        };
        rules = {
          "@systemd@/bin/journalctl" = "--	gen_context(system_u:object_r:systemd_journalctl_exec_t,s0)";
          "@systemd@/bin/systemd-analyze" = "--	gen_context(system_u:object_r:systemd_analyze_exec_t,s0)";
          "@systemd@/bin/systemd-cgtop" = "--	gen_context(system_u:object_r:systemd_cgtop_exec_t,s0)";
          "@systemd@/bin/systemd-coredump" = "--	gen_context(system_u:object_r:systemd_coredump_exec_t,s0)";
          "@systemd@/bin/systemd-hwdb" = "--	gen_context(system_u:object_r:systemd_hw_exec_t,s0)";
          "@systemd@/bin/systemd-machine-id-setup" =
            "--	gen_context(system_u:object_r:systemd_machine_id_setup_exec_t,s0)";
          "@systemd@/bin/systemd-nspawn" = "--	gen_context(system_u:object_r:systemd_nspawn_exec_t,s0)";
          "@systemd@/bin/systemd-stdio-bridge" =
            "--	gen_context(system_u:object_r:systemd_stdio_bridge_exec_t,s0)";
          "@systemd@/bin/systemd-sysusers" = "--	gen_context(system_u:object_r:systemd_sysusers_exec_t,s0)";
          "@systemd@/bin/systemd-tmpfiles" = "--	gen_context(system_u:object_r:systemd_tmpfiles_exec_t,s0)";
          "@systemd@/bin/systemd-tty-ask-password-agent" =
            "--	gen_context(system_u:object_r:systemd_passwd_agent_exec_t,s0)";
          "@systemd@/bin/systemd-notify" = "--	gen_context(system_u:object_r:systemd_notify_exec_t,s0)";

          # Systemd generators
          "@systemd@/lib/systemd/system-environment-generators/.*" =
            "--	gen_context(system_u:object_r:systemd_generator_exec_t,s0)";
          "@systemd@/lib/systemd/system-generators/.*" =
            "--	gen_context(system_u:object_r:systemd_generator_exec_t,s0)";
          "@systemd@/lib/systemd/user-environment-generators/.*" =
            "--	gen_context(system_u:object_r:systemd_generator_exec_t,s0)";
          "@systemd@/lib/systemd/user-generators/.*" =
            "--	gen_context(system_u:object_r:systemd_generator_exec_t,s0)";
          "@systemd@/libexec/podman/quadlet" =
            "--	gen_context(system_u:object_r:systemd_generator_exec_t,s0)";

          "@systemd@/lib/systemd/systemd-activate" =
            "--	gen_context(system_u:object_r:systemd_activate_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-backlight" =
            "--	gen_context(system_u:object_r:systemd_backlight_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-binfmt" =
            "--	gen_context(system_u:object_r:systemd_binfmt_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-cgroups-agent" =
            "--	gen_context(system_u:object_r:systemd_cgroups_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-coredump" =
            "--	gen_context(system_u:object_r:systemd_coredump_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-homed" = "--	gen_context(system_u:object_r:systemd_homed_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-homework" =
            "-- gen_context(system_u:object_r:systemd_homework_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-hostnamed" =
            "--	gen_context(system_u:object_r:systemd_hostnamed_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-localed" =
            "--	gen_context(system_u:object_r:systemd_locale_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-logind" =
            "--	gen_context(system_u:object_r:systemd_logind_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-machined" =
            "--	gen_context(system_u:object_r:systemd_machined_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-modules-load" =
            "--	gen_context(system_u:object_r:systemd_modules_load_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-networkd" =
            "--	gen_context(system_u:object_r:systemd_networkd_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-network-generator" =
            "--	gen_context(system_u:object_r:systemd_networkd_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-nsresourced" =
            "--	gen_context(system_u:object_r:systemd_nsresourced_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-nsresourcework" =
            "--	gen_context(system_u:object_r:systemd_nsresourced_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-pcrextend" =
            "--	gen_context(system_u:object_r:systemd_pcrphase_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-pcrlock" =
            "--	gen_context(system_u:object_r:systemd_pcrphase_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-pcrphase" =
            "--	gen_context(system_u:object_r:systemd_pcrphase_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-pstore" =
            "--	gen_context(system_u:object_r:systemd_pstore_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-resolved" =
            "--	gen_context(system_u:object_r:systemd_resolved_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-rfkill" =
            "--	gen_context(system_u:object_r:systemd_rfkill_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-socket-proxyd" =
            "--	gen_context(system_u:object_r:systemd_socket_proxyd_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-sysctl" =
            "--	gen_context(system_u:object_r:systemd_sysctl_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-tpm2-setup" =
            "--	gen_context(system_u:object_r:systemd_pcrphase_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-update-done" =
            "--	gen_context(system_u:object_r:systemd_update_done_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-user-runtime-dir" =
            "--	gen_context(system_u:object_r:systemd_user_runtime_dir_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-user-sessions" =
            "--	gen_context(system_u:object_r:systemd_sessions_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-userdbd" =
            "--	gen_context(system_u:object_r:systemd_userdbd_exec_t,s0)";
          "@systemd@/lib/systemd/systemd-userwork" =
            "--	gen_context(system_u:object_r:systemd_userdbd_exec_t,s0)";

          "@systemd@/lib/systemd/user(/.*)?" = "gen_context(system_u:object_r:systemd_user_unit_t,s0)";

          "@systemd@/lib/systemd/system/[^/]*halt.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@systemd@/lib/systemd/system/[^/]*hibernate.*" =
            "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@systemd@/lib/systemd/system/[^/]*power.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@systemd@/lib/systemd/system/[^/]*reboot.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@systemd@/lib/systemd/system/[^/]*shutdown.*" =
            "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@systemd@/lib/systemd/system/[^/]*sleep.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@systemd@/lib/systemd/system/[^/]*suspend.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@systemd@/lib/systemd/system/systemd-backlight.*" =
            "--	gen_context(system_u:object_r:systemd_backlight_unit_t,s0)";
          "@systemd@/lib/systemd/system/systemd-binfmt.*" =
            "--	gen_context(system_u:object_r:systemd_binfmt_unit_t,s0)";
          "@systemd@/lib/systemd/system/systemd-networkd.*" =
            "gen_context(system_u:object_r:systemd_networkd_unit_t,s0)";
          "@systemd@/lib/systemd/system/systemd-network-generator.*" =
            "gen_context(system_u:object_r:systemd_networkd_unit_t,s0)";
          "@systemd@/lib/systemd/system/systemd-rfkill.*" =
            "--	gen_context(system_u:object_r:systemd_rfkill_unit_t,s0)";
          "@systemd@/lib/systemd/system/systemd-socket-proxyd\.service" =
            "--	gen_context(system_u:object_r:systemd_socket_proxyd_unit_file_t,s0)";
          "@systemd@/lib/systemd/system/systemd-userdbd\.(service|socket)" =
            "--	gen_context(system_u:object_r:systemd_userdbd_unit_t,s0)";
          "@systemd@/lib/systemd/system/user@\.service" =
            "--	gen_context(system_u:object_r:systemd_user_manager_unit_t,s0)";

          # User units shipped by packages: next to `lib/systemd/user`, some
          # install them under `share/systemd/user` (dbus-broker). Without the
          # type they fall through to the store's blanket `usr_t`.
          "@units@/(lib|share)/systemd/user(/.*)?" = "gen_context(system_u:object_r:systemd_user_unit_t,s0)";

          "@units@/lib/systemd/system/[^/]*halt.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@units@/lib/systemd/system/[^/]*hibernate.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@units@/lib/systemd/system/[^/]*power.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@units@/lib/systemd/system/[^/]*reboot.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@units@/lib/systemd/system/[^/]*shutdown.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@units@/lib/systemd/system/[^/]*sleep.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@units@/lib/systemd/system/[^/]*suspend.*" = "--	gen_context(system_u:object_r:power_unit_t,s0)";
          "@units@/lib/systemd/system/systemd-backlight.*" =
            "--	gen_context(system_u:object_r:systemd_backlight_unit_t,s0)";
          "@units@/lib/systemd/system/systemd-binfmt.*" =
            "--	gen_context(system_u:object_r:systemd_binfmt_unit_t,s0)";
          "@units@/lib/systemd/system/systemd-networkd.*" =
            "gen_context(system_u:object_r:systemd_networkd_unit_t,s0)";
          "@units@/lib/systemd/system/systemd-network-generator.*" =
            "gen_context(system_u:object_r:systemd_networkd_unit_t,s0)";
          "@units@/lib/systemd/system/systemd-rfkill.*" =
            "--	gen_context(system_u:object_r:systemd_rfkill_unit_t,s0)";
          "@units@/lib/systemd/system/systemd-socket-proxyd\.service" =
            "--	gen_context(system_u:object_r:systemd_socket_proxyd_unit_file_t,s0)";
          "@units@/lib/systemd/system/systemd-userdbd\.(service|socket)" =
            "--	gen_context(system_u:object_r:systemd_userdbd_unit_t,s0)";
          "@units@/lib/systemd/system/user@\.service" =
            "--	gen_context(system_u:object_r:systemd_user_manager_unit_t,s0)";

          "@systemd@/share/factory(/.*)?" = "gen_context(system_u:object_r:systemd_factory_conf_t,s0)";

          "/run/user/%{USERID}/systemd/units(/.*)?" = "gen_context(system_u:object_r:systemd_user_unit_t,s0)";

          # `systemd-logind`'s varlink socket. The reference policy's
          # `systemd_stream_connect_logind()` interface expects clients to
          # connect to this path as `systemd_logind_runtime_t`, but its file
          # contexts only cover the `shutdown` and `users` children, so without
          # this rule the socket falls to the generic `/run/systemd(/.*)?` →
          # `init_runtime_t`. Fedora labels it `systemd_logind_var_run_t` (the
          # alias of this type) for the same reason.
          "/run/systemd/io.systemd.Login" = "-s gen_context(system_u:object_r:systemd_logind_runtime_t,s0)";
        };
      };
    };
  };

  config.security.selinux.modules.systemd.typeEnforcement = lib.mkAfter ''
    fs_watch_memory_pressure(systemd_hostnamed_t)

    auth_use_nsswitch(systemd_user_runtime_dir_t)

    gen_require(`
      type systemd_logind_t, systemd_logind_runtime_t;
    ')
    manage_sock_files_pattern(systemd_logind_t, systemd_logind_runtime_t, systemd_logind_runtime_t)
    init_runtime_filetrans(systemd_logind_t, systemd_logind_runtime_t, sock_file, "io.systemd.Login")

    gen_require(`
      type systemd_user_unit_t;
    ')

    # `systemd-user-runtime-dir` owns `/run/user/<uid>`; it enumerates the
    # `units` subdirectory it created (`mkdir_label()`) and removes it again
    # when the runtime directory is torn down.
    allow systemd_user_runtime_dir_t systemd_user_unit_t:dir list_dir_perms;
    allow systemd_user_runtime_dir_t systemd_user_unit_t:dir rmdir;

    # The user manager (`systemd --user`, a member of
    # `systemd_user_session_type`) owns its unit state directory
    # `/run/user/<uid>/systemd/units`: `manager_new()` creates it with
    # `mkdir_label()` of `xdg_user_runtime_dir("/systemd/units")`, and
    # `unit_export_state_files()`/`unit_unlink_state_files()` write and unlink
    # the `invocation:<unit>` symlinks in it (`symlink_atomic()`, i.e. a
    # temporary symlink renamed into place). PID1 does the same for
    # `/run/systemd/units`; both trees carry the unit-file type — the reference
    # policy labels `/run/systemd/units(/.*)?` `systemd_unit_t`, and SENix
    # mirrors that for the user copy with `systemd_user_unit_t`.
    #
    # The class checks fall on the type the *entry* is born with, not on the
    # parent: `mkdir()` and `symlink()` derive the dentry label and check
    # `create` on it (`may_create()` in `security/selinux/hooks.c`), and the
    # rename of the temporary symlink checks `rename` on the link. Fedora's
    # `systemd_create_unit_dirs()` (ported above) carries exactly the directory
    # `create` half; the rest of the entry management (the `write` the manager's
    # writability probe asks of the directory, and `add_name`/`remove_name` for
    # writing and unlinking the state links) stays with it because SENix keeps
    # the directory in the unit-file type. Fedora does not need those
    # separately: its user manager keeps the directory in the runtime type it
    # manages wholesale. Keeping the retype is the more precise option —
    # journald (see `senix_logging`) can be given read access to the unit state
    # without access to the rest of `systemd_user_runtime_t`.
    systemd_create_unit_dirs(systemd_user_session_type)
    allow systemd_user_session_type systemd_user_unit_t:dir {
      write
      add_name
      remove_name
    };
    allow systemd_user_session_type systemd_user_unit_t:lnk_file {
      create
      rename
      unlink
    };

    # The base access a systemd client domain needs (ported Fedora template,
    # see above).
    systemd_domain_template(systemd_user_session_type)

    # The user manager resolves the system profile — the `sw` symlink in the
    # system closure (a PATH prefix the `systemd-xdg-autostart-generator`
    # follows). The profile is the store's `/usr` analogue and labelled `usr_t`
    # (see `targeted/kernel/files.nix`), so reading the link is the standard
    # "usr symlink" access; `targeted/system/init.nix` grants the same to
    # `systemd_journal_init_t` for the identical link. Unit files themselves are
    # no longer covered by a blanket `usr_t` read: they carry their own labels
    # (see `targeted/system/init.nix`) and are read back with the ported
    # `systemd_read_unit_files()` above.
    files_read_usr_symlinks(systemd_user_session_type)
    systemd_read_unit_files(systemd_user_session_type)
  '';
}
