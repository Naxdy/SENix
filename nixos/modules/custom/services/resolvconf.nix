{
  config,
  lib,
  ...
}:
{
  config = lib.mkIf config.networking.resolvconf.enable {
    security.selinux = {
      modules.resolvconf = {
        layer = "services";
        interface = {
          summary = "Policy for openresolv and its state directory.";
          desc = ''
            <p>
              openresolv is a generic, root-privileged DNS registrar: callers
              hand it per-interface server lists and it rewrites
              /etc/resolv.conf from them. NixOS runs it from NetworkManager
              with rc-manager=resolvconf, and dhcpcd or VPN up/down hooks are
              further callers, so the script has a domain of its own rather
              than riding in the daemon that invokes it.
            </p>
            <p>
              The boot-time resolvconf.service oneshot runs the script with an
              explicit SELinuxContext; callers transition in automatically
              through the labeled entrypoint.
            </p>
          '';
          exports = {
            "resolvconf_exec" = {
              summary = "Execute the resolvconf script in the caller domain.";
              params = {
                "\$1" = {
                  name = "domain";
                  description = "Domain allowed access.";
                };
              };
              gen_require = ''
                type resolvconf_exec_t;
              '';
              content = ''
                can_exec(''$1,resolvconf_exec_t)
              '';
            };

            "resolvconf_domtrans" = {
              summary = "Execute and transition to the resolvconf domain.";
              desc = ''
                <p>
                  The store is mounted nosuid, so the kernel checks process2 on
                  top of the ordinary transition, as with every store exec.
                </p>
              '';
              params = {
                "\$1" = {
                  name = "domain";
                  description = "Domain allowed to transition.";
                };
              };
              gen_require = ''
                type resolvconf_t,resolvconf_exec_t;
                class file { execute execute_no_trans getattr open read };
                class process { transition };
                class process2 { nnp_transition nosuid_transition };
              '';
              content = ''
                corecmd_search_bin(''$1)
                domtrans_pattern(''$1,resolvconf_exec_t,resolvconf_t)
                allow ''$1 resolvconf_t:process2 { nnp_transition nosuid_transition };
              '';
            };

            "resolvconf_run" = {
              summary = ''
                Execute the resolvconf script in its own domain and allow the
                specified role the domain.
              '';
              params = {
                "\$1" = {
                  name = "domain";
                  description = "Domain allowed to transition.";
                };
                "\$2" = {
                  name = "role";
                  description = "Role allowed access.";
                };
              };
              content = ''
                resolvconf_domtrans(''$1)
                role ''$2 types resolvconf_t;
              '';
              rolecap = true;
            };

            "resolvconf_read_config" = {
              summary = "Read the resolvconf configuration.";
              params = {
                "\$1" = {
                  name = "domain";
                  description = "Domain allowed access.";
                };
              };
              gen_require = ''
                type resolvconf_conf_t;
              '';
              content = ''
                read_files_pattern(''$1,resolvconf_conf_t,resolvconf_conf_t)
                read_lnk_files_pattern(''$1,resolvconf_conf_t,resolvconf_conf_t)
              '';
            };

            "resolvconf_read_runtime_files" = {
              summary = "Read the registered resolvconf state.";
              desc = ''
                <p>
                  For consumers that show the server lists back, for example
                  a connection editor.
                </p>
              '';
              params = {
                "\$1" = {
                  name = "domain";
                  description = "Domain allowed access.";
                };
              };
              gen_require = ''
                type resolvconf_runtime_t;
              '';
              content = ''
                search_dirs_pattern(''$1,resolvconf_runtime_t,resolvconf_runtime_t)
                read_files_pattern(''$1,resolvconf_runtime_t,resolvconf_runtime_t)
                read_lnk_files_pattern(''$1,resolvconf_runtime_t,resolvconf_runtime_t)
              '';
            };

            "resolvconf_manage_runtime_files" = {
              summary = "Manage the registered resolvconf state.";
              desc = ''
                <p>
                  For consumers that register their servers themselves instead
                  of calling the script, for example rdnssd, which symlinks its
                  own resolv.conf into the interfaces directory.
                </p>
              '';
              params = {
                "\$1" = {
                  name = "domain";
                  description = "Domain allowed access.";
                };
              };
              gen_require = ''
                type resolvconf_runtime_t;
              '';
              content = ''
                manage_dirs_pattern(''$1,resolvconf_runtime_t,resolvconf_runtime_t)
                manage_files_pattern(''$1,resolvconf_runtime_t,resolvconf_runtime_t)
                manage_lnk_files_pattern(''$1,resolvconf_runtime_t,resolvconf_runtime_t)
              '';
            };
          };
        };
        typeEnforcement = ''
          policy_module(resolvconf)

          gen_require(`
            class file { read getattr open };
            class sock_file { create getattr setattr unlink write };
            class process { setfscreate };
            class process2 { nosuid_transition };
            type NetworkManager_t;
            type net_conf_t;
            type bin_t;
            attribute exec_type;
          ')

          type resolvconf_t;
          # The unit script is a plain bin_t file executed under
          # SELinuxContext, which is spec_domtrans_pattern of init_t.
          init_spec_daemon_domain(resolvconf_t,bin_t)
          allow init_t resolvconf_t:process2 nosuid_transition;
          type resolvconf_exec_t;
          files_type(resolvconf_exec_t)
          typeattribute resolvconf_exec_t exec_type;
          type resolvconf_conf_t;
          files_config_file(resolvconf_conf_t)
          type resolvconf_runtime_t;
          files_runtime_file(resolvconf_runtime_t)

          # `fsetid` for the `chmod g=u` the update runs on resolv.conf
          allow resolvconf_t self:capability { chown dac_override fowner fsetid sys_resource };
          allow resolvconf_t self:process setfscreate;
          allow resolvconf_t self:fifo_file rw_fifo_file_perms;

          # the wrapper execs the inner script in its own domain
          can_exec(resolvconf_t,resolvconf_exec_t)
          domain_entry_file(resolvconf_t,resolvconf_exec_t)
          corecmd_exec_bin(resolvconf_t)

          auth_use_nsswitch(resolvconf_t)
          sysnet_manage_config(resolvconf_t)
          files_read_etc_files(resolvconf_t)
          files_manage_etc_files(resolvconf_t)
          # rewriting resolv.conf: create/rename/unlink entries in /etc, and the
          # rewritten file keeps its network-config type
          allow resolvconf_t etc_t:dir { write add_name remove_name };
          files_etc_filetrans(resolvconf_t,net_conf_t,file,"resolv.conf")
          files_read_usr_symlinks(resolvconf_t)
          miscfiles_read_localization(resolvconf_t)
          fs_getattr_all_fs(resolvconf_t)

          read_files_pattern(resolvconf_t,resolvconf_conf_t,resolvconf_conf_t)
          read_lnk_files_pattern(resolvconf_t,resolvconf_conf_t,resolvconf_conf_t)

          manage_dirs_pattern(resolvconf_t,resolvconf_runtime_t,resolvconf_runtime_t)
          manage_files_pattern(resolvconf_t,resolvconf_runtime_t,resolvconf_runtime_t)
          manage_lnk_files_pattern(resolvconf_t,resolvconf_runtime_t,resolvconf_runtime_t)
          files_runtime_filetrans(resolvconf_t,resolvconf_runtime_t,{dir file sock_file})

          # NetworkManager may create the configuration itself; label it here.
          files_etc_filetrans(NetworkManager_t,resolvconf_conf_t,file,"resolvconf.conf")

          # The boot-time update and every NetworkManager invocation restart the
          # name cache through `libc_restart` (a systemctl try-restart call).
          ${lib.optionalString config.services.nscd.enable ''
            optional_policy(`
              nscd_systemctl(resolvconf_t)
            ')
          ''}
        '';
        fileContext = {
          storePaths = {
            resolvconf = [ config.networking.resolvconf.package ];
            conf = [ (lib.removeSuffix "/*" config.environment.etc."resolvconf.conf".source) ];
          };
          rules = {
            "@resolvconf@/bin/resolvconf" = "--	gen_context(system_u:object_r:resolvconf_exec_t,s0)";
            "@resolvconf@/bin/.resolvconf-wrapped" = "--	gen_context(system_u:object_r:resolvconf_exec_t,s0)";
            "@conf@/resolvconf\\.conf" = "--	gen_context(system_u:object_r:resolvconf_conf_t,s0)";
            "/etc/resolvconf.conf" = "-l	gen_context(system_u:object_r:resolvconf_conf_t,s0)";
            "/run/resolvconf(/.*)?" = "gen_context(system_u:object_r:resolvconf_runtime_t,s0)";
          };
        };
      };
    };

    systemd.services.resolvconf.serviceConfig.SELinuxContext =
      lib.mkIf config.networking.resolvconf.enable "system_u:system_r:resolvconf_t:s0";
  };
}
