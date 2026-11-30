{ lib, ... }: {
  config.security.selinux.modules.wireplumber = {
    layer = "apps";
    typeEnforcement = lib.mkAfter ''
      corecmd_list_bin(wireplumber_t)
      # /etc/selinux/config (libselinux initialisation).
      seutil_read_config(wireplumber_t)
      dev_rw_dma_dev(wireplumber_t)
      optional_policy(`
        xserver_read_xdm_lib_files(wireplumber_t)
        xserver_manage_xdm_lib_files(wireplumber_t)
      ')
    '';
  };
}
