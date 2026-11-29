{ lib, ... }: {
  config.security.selinux.modules.wireplumber = {
    layer = "apps";
    typeEnforcement = lib.mkAfter ''
      # /etc/selinux/config (libselinux initialisation).
      seutil_read_config(wireplumber_t)
      # Read the XDM var/lib tree: WirePlumber links libselinux, but it also
      # runs inside display-manager greeter sessions, where the session user's
      # HOME is /var/lib/<dm> (xdm_var_lib_t). xdg_search_config_dirs()
      # therefore probes $HOME/.config there, which
      # userdom_search_user_home_dirs() does not cover. Same approach as
      # refpolicy apps/pulseaudio.te.
      optional_policy(`
        xserver_read_xdm_lib_files(wireplumber_t)
      ')
    '';
  };
}
