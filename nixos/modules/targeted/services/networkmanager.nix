{ config, lib, ... }: {
  options.networking.networkManager.selinuxSupport = lib.mkOption {
    type = lib.types.bool;
    default = config.security.selinux.enable;
    defaultText = lib.literalExpression "config.security.selinux.enable";
    description = ''
      Whether to add SELinux modules for this program.
    '';
  };

  config = {
    security.selinux.modules.networkmanager = lib.mkIf config.networking.networkmanager.enable {
      typeEnforcement = lib.mkAfter ''
        domain_entry_file(NetworkManager_t,bin_t)
        read_lnk_files_pattern(NetworkManager_t,NetworkManager_etc_rw_t,NetworkManager_etc_rw_t)
        allow NetworkManager_t self:capability sys_resource;

        optional_policy(`
          nscd_systemctl(NetworkManager_t)
        ')
      '';

      fileContext = {
        storePaths.networkmanager = [
          config.networking.networkmanager.package
        ];
        rules = {
          "@networkmanager@/etc/rc\\.d/init\\.d/wicd" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_initrc_exec_t,s0)";
          "@networkmanager@/etc/NetworkManager(/.*)?" =
            lib.mkDefault "gen_context(system_u:object_r:NetworkManager_etc_t,s0)";
          "@networkmanager@/etc/NetworkManager/NetworkManager\\.conf" =
            lib.mkDefault "gen_context(system_u:object_r:NetworkManager_etc_rw_t,s0)";
          "@networkmanager@/etc/NetworkManager/system-connections(/.*)?" =
            lib.mkDefault "gen_context(system_u:object_r:NetworkManager_etc_rw_t,s0)";
          "@networkmanager@/etc/NetworkManager/dispatcher\\.d(/.*)?" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_initrc_exec_t,s0)";
          "@networkmanager@/etc/dhcp/manager-settings\\.conf" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_etc_rw_t,s0)";
          "@networkmanager@/etc/dhcp/wireless-settings\\.conf" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_etc_rw_t,s0)";
          "@networkmanager@/etc/dhcp/wired-settings\\.conf" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_etc_rw_t,s0)";
          "@networkmanager@/etc/iwd/main\\.conf" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_etc_t,s0)";
          "@networkmanager@/etc/wicd/manager-settings\\.conf" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_etc_rw_t,s0)";
          "@networkmanager@/etc/wicd/wireless-settings\\.conf" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_etc_rw_t,s0)";
          "@networkmanager@/etc/wicd/wired-settings\\.conf" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_etc_rw_t,s0)";
          "@networkmanager@/lib/NetworkManager/nm-dispatcher.*" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_initrc_exec_t,s0)";
          "@networkmanager@/lib/networkmanager/nm-dispatcher.*" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_initrc_exec_t,s0)";
          "@networkmanager@/libexec/nm-dispatcher.*" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";
          "@networkmanager@/libexec/iwd" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";
          "@networkmanager@/lib/systemd/system/[^/]*NetworkManager.*" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_unit_t,s0)";
          "@networkmanager@/lib/systemd/system/[^/]*iwd.*" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_unit_t,s0)";
          "@networkmanager@/lib/systemd/system/[^/]*wpa_supplicant.*" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_unit_t,s0)";
          "@networkmanager@/bin/NetworkManager" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";
          "@networkmanager@/bin/NetworkManagerDispatcher" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";
          "@networkmanager@/bin/iwctl" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";
          "@networkmanager@/bin/iwmon" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";
          "@networkmanager@/bin/nm-system-settings" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";
          "@networkmanager@/bin/wicd" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";
          "@networkmanager@/bin/wpa_cli" =
            lib.mkDefault "-- gen_context(system_u:object_r:wpa_cli_exec_t,s0)";
          "@networkmanager@/bin/wpa_supplicant" =
            lib.mkDefault "-- gen_context(system_u:object_r:NetworkManager_exec_t,s0)";

          "/run/resolvconf(/.*)?" = lib.mkIf config.networking.resolvconf.enable (
            lib.mkDefault "gen_context(system_u:object_r:NetworkManager_runtime_t,s0)"
          );
        };
      };
    };

    systemd.services.resolvconf.serviceConfig.SELinuxContext = lib.mkIf (
      config.networking.networkmanager.enable && config.networking.resolvconf.enable
    ) "system_u:system_r:NetworkManager_t:s0";
  };
}
